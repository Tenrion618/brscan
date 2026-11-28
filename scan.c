/*
 * brscan scan - probe a list of targets and write one verdict per target.
 *
 * A probe is one HTTP request for the 23 MB stream. Each one runs in a forked
 * child: a vulnerable decoder copies past its ring buffer and dies, and the
 * child takes the wrecked heap with it instead of the scanner.
 *
 * The stream only shows itself in its last bytes (the switch sits in the tail),
 * so the body has to be decoded all the way through. The verdict is the decoded
 * length: a patched decoder stops at 5 098 with code -17, a vulnerable one dies
 * around there and never returns, and a leak past 4 195 643 is enough on its own,
 * the connection is dropped right away then.
 *
 *   brscan scan list.txt [--out f.jsonl] [--resume] [--rate n] [--conc n]
 *
 * Verdicts go to stdout and to --out as they finish. SIGINT stops the pool,
 * waits for what is in flight and keeps every line already written.
 */
#define _GNU_SOURCE
#include "scan.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DEFCONC    256
#define MAXCONC    4096
#define DEFTIMEOUT 10
#define VULNLEN    8391286L
#define VULNMIN    (VULNLEN / 2)
#define PATCHED    5098L
#define PATCHTOL   64L
#define TICK       5          // ms per loop pass when nothing else happens
#define REPORTMS   2000
#define URLMAX     2048
#define HOSTMAX    300
#define REQMAX     1400

// exit codes, the parent counts them
#define R_VULN  0
#define R_PATCH 1
#define R_ERR   2

enum { SRC_URL, SRC_RANGE };

struct src {
    int kind;
    char *url;             // SRC_URL, normalized and ready to send
    uint32_t lo, hi;       // SRC_RANGE, host byte order
    uint16_t port;
    uint64_t start;        // targets before this block
    uint64_t n;
};

struct cfg {
    const char *out;
    int outfd;
    int conc;
    int timeout;
    int rate;              // probes per second, 0 - unlimited
    int resume;
};

struct probe {
    char url[URLMAX];
    char host[HOSTMAX];    // what the verdict line names
    char target[HOSTMAX];  // connect host, brackets stripped
    int port;
    int64_t t0;
    int outfd;
};

static struct src *srcs;
static size_t nsrc, capsrc;
static uint64_t total, nextidx, done, nvuln, npatch, nerr, nskip, nloaded;
static int nlive, stopping, fatal;
static struct cfg cfg = { .conc = DEFCONC, .timeout = DEFTIMEOUT, .outfd = -1 };

/* --------------------------------- utils --------------------------------- */

static int64_t nowms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void say(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0) (void)!write(2, buf, (size_t)n < sizeof buf ? (size_t)n : sizeof buf - 1);
}

static void full_write(int fd, const void *buf, size_t n) {
    const char *p = buf;
    while (n) {
        ssize_t r = write(fd, p, n);
        if (r > 0) {
            p += r;
            n -= (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        return;
    }
}

static uint64_t hashstr(const char *s) {
    uint64_t h = 1469598103934665603ULL;
    for (; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 1099511628211ULL;
    }
    return h;
}

/* ------------------------------- resume set ------------------------------ */

static char **rtab;
static size_t rmask;

static void rset_add(const char *url) {
    uint64_t h = hashstr(url);
    for (size_t k = 0; k < 32; k++) {
        size_t i = (h + k) & rmask;
        if (!rtab[i]) {
            rtab[i] = strdup(url);
            return;
        }
        if (!strcmp(rtab[i], url)) return;
    }
}

static int rset_has(const char *url) {
    if (!rtab) return 0;
    uint64_t h = hashstr(url);
    for (size_t k = 0; k < 32; k++) {
        size_t i = (h + k) & rmask;
        if (!rtab[i]) return 0;
        if (!strcmp(rtab[i], url)) return 1;
    }
    return 0;
}

// a json line carries the url unescaped apart from \/ and \"
static int unescape(char *s) {
    char *o = s;
    for (char *p = s; *p; p++) {
        if (*p == '\\' && (p[1] == '/' || p[1] == '"' || p[1] == '\\')) p++;
        *o++ = *p;
    }
    *o = 0;
    return 0;
}

static int rset_load(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        say("resume: no %s yet, nothing to skip\n", path);
        return 0;
    }
    char *line = NULL;
    size_t cap = 0, want = 1 << 10;
    ssize_t n;
    while ((n = getline(&line, &cap, f)) > 0) want++;
    rewind(f);

    rmask = 1;
    while (rmask < want * 2) rmask <<= 1;
    rmask -= 1;
    rtab = calloc(rmask + 1, sizeof *rtab);
    if (!rtab) {
        free(line);
        fclose(f);
        return -1;
    }
    while ((n = getline(&line, &cap, f)) > 0) {
        char *p = strstr(line, "\"url\":\"");
        if (!p) continue;
        p += 7;
        char *e = strchr(p, '"');
        if (!e) continue;
        *e = 0;
        unescape(p);
        rset_add(p);
        nloaded++;
    }
    free(line);
    fclose(f);
    return 0;
}

/* -------------------------------- targets -------------------------------- */

static int add_src(int kind, const char *url, uint32_t lo, uint32_t hi, int port) {
    if (total > (1ull << 24)) {
        say("more than 16M targets, split the list\n");
        return -1;
    }
    if (nsrc == capsrc) {
        size_t cap = capsrc ? capsrc * 2 : 64;
        struct src *s = realloc(srcs, cap * sizeof *s);
        if (!s) return -1;
        srcs = s;
        capsrc = cap;
    }
    struct src *s = &srcs[nsrc];
    memset(s, 0, sizeof *s);
    s->kind = kind;
    s->lo = lo;
    s->hi = hi;
    s->port = (uint16_t)port;
    s->start = total;
    if (kind == SRC_URL) {
        s->url = strdup(url);
        if (!s->url) return -1;
        s->n = 1;
    } else {
        s->n = (uint64_t)hi - lo + 1;
    }
    total += s->n;
    nsrc++;
    return 0;
}

// index -> source block, the blocks are cumulative
static struct src *src_of(uint64_t idx) {
    size_t lo = 0, hi = nsrc - 1;
    while (lo < hi) {
        size_t mid = lo + (hi - lo + 1) / 2;
        if (srcs[mid].start <= idx) lo = mid;
        else hi = mid - 1;
    }
    return &srcs[lo];
}

// "a.b.c.d/x" -> first and last address of the prefix, bits outside it off
static int cidr(const char *s, uint32_t *lo, uint32_t *hi) {
    char ip[64];
    const char *slash = strchr(s, '/');
    if (!slash || (size_t)(slash - s) >= sizeof ip) return -1;
    memcpy(ip, s, (size_t)(slash - s));
    ip[slash - s] = 0;
    char *end = NULL;
    long bits = strtol(slash + 1, &end, 10);
    if (end == slash + 1 || bits < 0 || bits > 32) return -1;
    struct in_addr a;
    if (inet_pton(AF_INET, ip, &a) != 1) return -1;
    uint32_t mask = bits ? 0xffffffffu << (32 - bits) : 0;
    uint32_t v = ntohl(a.s_addr) & mask;
    *lo = v;
    *hi = v | ~mask;
    return 0;
}

/*
 * "a.b.c.d/x[:port]" or "a.b.c.d-e.f.g.h[:port]". The port may sit behind
 * either end of a range, ":p" is taken off the last one first.
 */
static int add_range(const char *s) {
    char buf[128];
    size_t sl = strlen(s);
    if (sl > sizeof buf - 1) sl = sizeof buf - 1;
    memcpy(buf, s, sl);
    buf[sl] = 0;

    // a colon introduces a port when digits run from it to a delimiter
    int port = 0;
    for (char *c = strchr(buf, ':'); c; c = strchr(buf, ':')) {
        char *d = c + 1;
        while (*d >= '0' && *d <= '9') d++;
        if (d == c + 1 || !(*d == 0 || *d == '-' || *d == '/' || *d == ':')) return -1;
        int p = atoi(c + 1);
        if (port && p != port) return -1;
        port = p;
        memmove(c, d, strlen(d) + 1);
    }
    if (!port) port = 80;
    if (port < 1 || port > 65535) return -1;

    uint32_t lo, hi;
    char *dash = strchr(buf, '-');
    if (strchr(buf, '/')) {
        if (cidr(buf, &lo, &hi)) return -1;
    } else if (dash) {
        struct in_addr a, b;
        *dash = 0;
        if (inet_pton(AF_INET, buf, &a) != 1) return -1;
        if (inet_pton(AF_INET, dash + 1, &b) != 1) return -1;
        lo = ntohl(a.s_addr);
        hi = ntohl(b.s_addr);
        if (lo > hi) return -1;
    } else {
        struct in_addr a;
        if (inet_pton(AF_INET, buf, &a) != 1) return -1;
        lo = hi = ntohl(a.s_addr);
    }
    return add_src(SRC_RANGE, NULL, lo, hi, port);
}

/*
 * One input line. Either an explicit http url, kept as written apart from the
 * path default, or an ip range that expands to /oob. The probe route wants
 * force=1, otherwise the server dedupes a repeat of the same client to 204.
 */
static int add_line(const char *line) {
    char buf[URLMAX], out[URLMAX];
    snprintf(buf, sizeof buf, "%s", line);
    size_t bl = strlen(buf);
    while (bl && strchr(" \t\r\n", buf[bl - 1])) buf[--bl] = 0;
    char *s = buf;
    while (*s == ' ' || *s == '\t') s++;
    if (!*s) return 0;
    if (strncasecmp(s, "http://", 7)) return add_range(s);

    s += 7;
    char host[HOSTMAX];
    const char *path;
    size_t hl;
    if (*s == '[') {
        const char *rb = strchr(s, ']');
        if (!rb) return -1;
        hl = (size_t)(rb - s) + 1;
        path = rb + 1;
    } else {
        const char *sl = strpbrk(s, "/?");
        hl = sl ? (size_t)(sl - s) : strlen(s);
        path = s + hl;
    }
    if (!hl || hl >= sizeof host) return -1;
    memcpy(host, s, hl);
    host[hl] = 0;

    if (!*path || (*path == '/' && !path[1])) {
        snprintf(out, sizeof out, "http://%s/oob?force=1", host);
    } else if (strchr(path, '?')) {
        snprintf(out, sizeof out, "http://%s%s", host, path);
    } else {
        snprintf(out, sizeof out, "http://%s%s?force=1", host, path);
    }
    return add_src(SRC_URL, out, 0, 0, 80);
}

static int load_list(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) {
        perror(path);
        return -1;
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    long no = 0;
    int rc = 0;
    while ((n = getline(&line, &cap, f)) > 0) {
        no++;
        if (line[0] == '#' || line[0] == '\n') continue;
        if (add_line(line)) {
            say("line %ld: cannot parse \"%.60s\"\n", no, line);
            continue;
        }
        if (total > (1ull << 24)) {
            rc = -1;
            break;
        }
    }
    free(line);
    fclose(f);
    return rc;
}

static void build(uint64_t idx, struct probe *p) {
    memset(p, 0, sizeof *p);
    struct src *s = src_of(idx);
    if (s->kind == SRC_URL) {
        snprintf(p->url, sizeof p->url, "%s", s->url);
    } else {
        struct in_addr a = { .s_addr = htonl((uint32_t)(s->lo + (idx - s->start))) };
        char ip[32];
        if (!inet_ntop(AF_INET, &a, ip, sizeof ip)) return;
        snprintf(p->url, sizeof p->url, "http://%s:%u/oob?force=1", ip, s->port);
    }

    // the authority is what the verdict line names, port included
    const char *as = p->url + 7;
    size_t al = strcspn(as, "/?");
    if (al >= sizeof p->host) al = sizeof p->host - 1;
    memcpy(p->host, as, al);
    p->host[al] = 0;

    // cut the port off into target, the verdict line keeps it in host
    size_t he = al;
    char *colon = *p->host == '[' ? strstr(p->host, "]:") : strchr(p->host, ':');
    p->port = 80;
    if (colon) {
        int off = *colon == ']' ? 2 : 1;
        if (colon[off]) p->port = atoi(colon + off);
        he = (size_t)(colon - p->host);
    }
    if (he > 1 && p->host[0] == '[' && p->host[he - 1] == ']') {
        memcpy(p->target, p->host + 1, he - 2);
        p->target[he - 2] = 0;
    } else {
        memcpy(p->target, p->host, he < sizeof p->target ? he : sizeof p->target - 1);
        p->target[he < sizeof p->target ? he : sizeof p->target - 1] = 0;
    }
    if (p->port < 1 || p->port > 65535) p->port = 80;
}

/* -------------------------------- the probe ------------------------------ */

static struct probe *gp;                       // for the crash handler
static long leaked;                            // bytes decoded, for the handler

static void emit(const char *verdict, int rc, long len, int code) {
    int64_t ms = nowms() - gp->t0;
    char line[HOSTMAX + 64], js[2 * URLMAX + 512], esc[2 * URLMAX];
    int n = snprintf(line, sizeof line, "%s %s %lld\n", gp->host, verdict,
                     (long long)ms);
    if (n > 0) full_write(1, line, (size_t)n < sizeof line ? (size_t)n : sizeof line - 1);

    size_t o = 0;
    for (const char *p = gp->url; *p && o + 3 < sizeof esc; p++) {
        if (*p == '"' || *p == '\\') esc[o++] = '\\';
        if (*p == '/') esc[o++] = '\\';
        esc[o++] = *p;
    }
    esc[o] = 0;
    n = snprintf(js, sizeof js,
        "{\"host\":\"%s\",\"url\":\"%s\",\"verdict\":\"%s\",\"ms\":%lld,"
        "\"len\":%ld,\"err\":%d}\n", gp->host, esc, verdict, (long long)ms, len, code);
    if (n > 0 && gp->outfd > 0)
        full_write(gp->outfd, js, (size_t)n < sizeof js ? (size_t)n : sizeof js - 1);
    _exit(rc);
}

/*
 * A vulnerable decoder walks off the ring buffer inside the call and takes the
 * process with it. Whatever was decoded by then is the leak.
 */
static void on_crash(int sig) {
    (void)sig;
    if (leaked < 5000) emit("inconclusive", R_ERR, leaked, 0);
    emit("vuln", R_VULN, leaked, 0);
}

static int wait_ev(int fd, short ev, int64_t dl) {
    for (;;) {
        int64_t left = dl - nowms();
        if (left <= 0) return -1;
        struct pollfd p = { .fd = fd, .events = ev };
        int r = poll(&p, 1, (int)left);
        if (!r) return -1;
        if (r > 0) return 0;
        if (errno != EINTR) return -1;
    }
}

static int dial(const char *host, int port, int64_t dl) {
    char ps[8];
    snprintf(ps, sizeof ps, "%d", port);

    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, ps, &hints, &ai)) return -1;

    int fd = -1;
    for (struct addrinfo *a = ai; a && fd < 0; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        int r = connect(fd, a->ai_addr, a->ai_addrlen);
        if (!r) break;
        if (errno == EINPROGRESS && !wait_ev(fd, POLLOUT, dl)) {
            int err = 0;
            socklen_t el = sizeof err;
            if (!getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) && !err) break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(ai);
    return fd;
}

struct in {
    int fd;
    unsigned char buf[65536];
    size_t pos, len;
    int64_t dl;
};

// 0 - data, 1 - eof, -1 - timeout or error. Every read pushes the deadline.
static int fill(struct in *in) {
    if (in->pos < in->len) return 0;
    for (;;) {
        ssize_t r = read(in->fd, in->buf, sizeof in->buf);
        if (r > 0) {
            in->pos = 0;
            in->len = (size_t)r;
            in->dl = nowms() + cfg.timeout * 1000L;
            return 0;
        }
        if (!r) return 1;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (!wait_ev(in->fd, POLLIN, in->dl)) continue;
            return -1;
        }
        return -1;
    }
}

// returns the line length without the CRLF, -1 when the peer is gone
static int read_line(struct in *in, char *out, size_t cap) {
    size_t o = 0;
    for (;;) {
        if (in->pos == in->len && fill(in)) return -1;
        while (in->pos < in->len) {
            char ch = (char)in->buf[in->pos++];
            if (ch == '\n') {
                if (o && out[o - 1] == '\r') o--;
                out[o] = 0;
                return (int)o;
            }
            if (o + 1 < cap) out[o++] = ch;
        }
    }
}

struct verdict {
    long decoded;
    int code;
    int ended;
};


// 1 - the probe is decided, 0 - feed me more
static int feed(BrotliDecoderState *st, const unsigned char *in, size_t n,
                struct verdict *v) {
    static unsigned char out[65536];
    size_t off = 0;
    for (;;) {
        size_t in_avail = n - off, out_avail = sizeof out;
        const unsigned char *ip = in + off;
        unsigned char *op = out;
        BrotliDecoderResult r =
            BrotliDecoderDecompressStream(st, &in_avail, &ip, &out_avail, &op, NULL);
        off = n - in_avail;
        v->decoded += (long)(sizeof out - out_avail);
        leaked = v->decoded;
        if (r == BROTLI_DECODER_RESULT_ERROR) {
            v->code = BrotliDecoderGetErrorCode(st);
            return 1;
        }
        if (r == BROTLI_DECODER_RESULT_SUCCESS) {
            v->ended = 1;
            return 1;
        }
        if (v->decoded > VULNMIN) return 1;   // leaked enough, drop the connection
        // a small input can decode into much more than one output buffer
        if (r == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT && out_avail < sizeof out)
            continue;
        if (off == n) return 0;
    }
}

/*
 * Decodes the body. Chunked is what the server speaks, a content length works
 * too and a bare EOF framed body is the last resort. -1 - transport failure.
 */
static int read_body(struct in *in, BrotliDecoderState *st, int chunked,
                     long clen, struct verdict *v) {
    char line[160];

    for (;;) {
        if (chunked) {
            if (read_line(in, line, sizeof line) < 0) return -1;
            long size = strtol(line, NULL, 16);
            if (size <= 0) {                       // last chunk, then the trailer
                while (read_line(in, line, sizeof line) > 0) ;
                v->ended = 1;
                return 0;
            }
            while (size > 0) {
                if (in->pos == in->len && fill(in)) return -1;
                size_t take = in->len - in->pos;
                if (take > (size_t)size) take = (size_t)size;
                int stop = feed(st, in->buf + in->pos, take, v);
                in->pos += take;
                size -= (long)take;
                if (stop) return 0;
            }
            if (read_line(in, line, sizeof line) < 0) return -1;   // CRLF
        } else if (clen >= 0) {
            if (!clen) {
                v->ended = 1;
                return 0;
            }
            if (in->pos == in->len && fill(in)) return -1;
            size_t take = in->len - in->pos;
            if (take > (size_t)clen) take = (size_t)clen;
            int stop = feed(st, in->buf + in->pos, take, v);
            in->pos += take;
            clen -= (long)take;
            if (stop) return 0;
        } else {
            if (fill(in)) {
                v->ended = 1;
                return 0;
            }
            size_t have = in->len - in->pos;
            if (feed(st, in->buf + in->pos, have, v)) return 0;
            in->pos = in->len;
        }
    }
}

static void child_main(void) {
    static char altstack[65536];
    stack_t ss = { .ss_sp = altstack, .ss_size = sizeof altstack };
    sigaltstack(&ss, NULL);
    struct sigaction act;
    memset(&act, 0, sizeof act);
    act.sa_handler = on_crash;
    act.sa_flags = SA_ONSTACK | SA_NODEFER | SA_RESETHAND;
    sigaction(SIGSEGV, &act, NULL);
    sigaction(SIGBUS, &act, NULL);
    signal(SIGPIPE, SIG_IGN);

    struct verdict v = { 0, 0, 0 };
    BrotliDecoderState *st = BrotliDecoderCreateInstance(NULL, NULL, NULL);
    if (!st) { emit("error", R_ERR, 0, 0); return; }

    char url[URLMAX], path[URLMAX], req[REQMAX];
    snprintf(url, sizeof url, "%s", gp->url);

    // 204 - the server screened us out, a second try forces the probe
    for (int attempt = 0; attempt < 2; attempt++) {
        const char *slash = strchr(url + 7, '/');
        snprintf(path, sizeof path, "%s", slash ? slash : "/oob?force=1");

        int rl = snprintf(req, sizeof req,
            "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: brscan\r\n"
            "Accept-Encoding: br\r\nConnection: close\r\n\r\n", path, gp->host);
        if (rl <= 0 || (size_t)rl >= sizeof req) emit("error", R_ERR, 0, 0);

        int fd = dial(gp->target, gp->port, nowms() + cfg.timeout * 1000L);
        if (fd < 0) emit("error", R_ERR, 0, 0);
        if (send(fd, req, (size_t)rl, 0) != rl) {
            close(fd);
            emit("error", R_ERR, 0, 0);
        }

        struct in in;
        memset(&in, 0, sizeof in);
        in.fd = fd;
        in.dl = nowms() + cfg.timeout * 1000L;

        char line[512];
        if (read_line(&in, line, sizeof line) < 0) {
            close(fd);
            emit("error", R_ERR, 0, 0);
        }
        int status = strlen(line) > 9 ? atoi(line + 9) : 0;
        long clen = -1;
        int chunked = 0;
        while (read_line(&in, line, sizeof line) > 0) {
            if (!strncasecmp(line, "transfer-encoding:", 18) && strcasestr(line, "chunked"))
                chunked = 1;
            else if (!strncasecmp(line, "content-length:", 15))
                clen = atol(line + 15);
        }

        if (status == 204 && !attempt) {
            close(fd);
            snprintf(url + strlen(url), sizeof url - strlen(url), "%sforce=1",
                     strchr(url, '?') ? "&" : "?");
            continue;
        }
        if (status != 200 || (!chunked && clen < 0)) {
            close(fd);
            emit("error", R_ERR, v.decoded, 0);
        }
        read_body(&in, st, chunked, clen, &v);
        close(fd);
        break;
    }

    BrotliDecoderDestroyInstance(st);
    if (v.code == BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH)
        emit("patched", R_PATCH, v.decoded, v.code);
    if (v.decoded > VULNMIN) emit("vuln", R_VULN, v.decoded, v.code);
    if (v.ended && v.decoded >= PATCHED - PATCHTOL && v.decoded <= PATCHED + PATCHTOL)
        emit("patched", R_PATCH, v.decoded, v.code);
    emit("error", R_ERR, v.decoded, v.code);
}

/* -------------------------------- the pool ------------------------------- */

static int spawn(const struct probe *p) {
    struct probe *slot = malloc(sizeof *slot);     // the child takes a copy
    if (!slot) return -1;
    *slot = *p;
    slot->t0 = nowms();
    slot->outfd = cfg.outfd;
    fflush(stdout);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        free(slot);
        return -1;
    }
    if (!pid) {
        struct probe mine = *slot;               // the parent frees its copy
        gp = &mine;
        child_main();
    }
    free(slot);
    gp = NULL;
    nlive++;
    return 0;
}

int scan_main(int argc, char **argv) {
    const char *list = NULL;
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--out") || !strcmp(a, "-o") ||
            !strcmp(a, "--conc") || !strcmp(a, "-c") ||
            !strcmp(a, "--rate") || !strcmp(a, "--timeout")) {
            if (i + 1 >= argc) {
                say("%s needs a value\n", a);
                return 2;
            }
            const char *val = argv[++i];
            if (!strcmp(a, "--out") || !strcmp(a, "-o")) cfg.out = val;
            else if (!strcmp(a, "--conc") || !strcmp(a, "-c")) cfg.conc = atoi(val);
            else if (!strcmp(a, "--rate")) cfg.rate = atoi(val);
            else cfg.timeout = atoi(val);
        } else if (!strcmp(a, "--resume")) {
            cfg.resume = 1;
        } else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            say("scan <list> [-o f] [--resume] [--rate n] [-c n] [--timeout s]\n");
            return 0;
        } else if (a[0] == '-') {
            say("unknown option %s\n", a);
            return 2;
        } else if (!list) {
            list = a;
        } else {
            say("one list at a time\n");
            return 2;
        }
    }
    if (!list) {
        say("scan <list> [-o f] [--resume] [--rate n] [-c n]\n");
        return 2;
    }
    if (cfg.conc < 1) cfg.conc = 1;
    if (cfg.conc > MAXCONC) cfg.conc = MAXCONC;
    if (cfg.timeout < 1) cfg.timeout = DEFTIMEOUT;
    if (cfg.rate < 0) cfg.rate = 0;

    if (load_list(list)) {
        for (size_t i = 0; i < nsrc; i++) free(srcs[i].url);
        free(srcs);
        return 2;
    }
    if (!total) {
        say("no targets in %s\n", list);
        for (size_t i = 0; i < nsrc; i++) free(srcs[i].url);
        free(srcs);
        return 2;
    }

    // SIGINT is blocked for the whole run: the children inherit the block and
    // never die mid-probe, the parent picks the signal up with sigtimedwait
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigprocmask(SIG_BLOCK, &set, &old);
    signal(SIGPIPE, SIG_IGN);

    if (cfg.resume && !cfg.out) say("resume needs --out\n");
    if (cfg.resume && cfg.out && rset_load(cfg.out)) {
        for (size_t i = 0; i < nsrc; i++) free(srcs[i].url);
        free(srcs);
        return 2;
    }
    if (cfg.out) {
        cfg.outfd = open(cfg.out, O_WRONLY | O_APPEND | O_CREAT, 0644);
        if (cfg.outfd < 0) {
            perror(cfg.out);
            for (size_t i = 0; i < nsrc; i++) free(srcs[i].url);
            free(srcs);
            if (rtab) {
                for (size_t i = 0; i <= rmask; i++) free(rtab[i]);
                free(rtab);
            }
            return 2;
        }
    }

    struct rlimit rl;
    if (!getrlimit(RLIMIT_NOFILE, &rl)) {
        rl.rlim_cur = rl.rlim_max;
        setrlimit(RLIMIT_NOFILE, &rl);
    }

    say("scan %llu targets, conc %d, timeout %d s, rate %s%s\n",
        (unsigned long long)total, cfg.conc, cfg.timeout,
        cfg.rate ? "limited" : "unlimited", cfg.resume ? ", resume" : "");
    if (nloaded) say("resume: %llu lines already in %s\n",
                     (unsigned long long)nloaded, cfg.out);

    int64_t t_start = nowms(), t_report = t_start, t_refill = t_start;
    int64_t win_start = t_start, win_n = 0;
    double budget = 0;

    while ((!stopping && nextidx < total) || nlive) {
        int status;
        pid_t pid;
        while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
            nlive--;
            done++;
            if (WIFEXITED(status)) {
                if (WEXITSTATUS(status) == R_VULN) nvuln++;
                else if (WEXITSTATUS(status) == R_PATCH) npatch++;
                else nerr++;
            } else {
                nerr++;
            }
        }

        if (fatal) stopping = 1;
        long nap = TICK;
        while (!stopping && nlive < cfg.conc && nextidx < total) {
            int64_t t = nowms();
            if (cfg.rate) {
                budget += (double)(t - t_refill) * (double)cfg.rate / 1000.0;
                if (budget > (double)cfg.conc) budget = (double)cfg.conc;
                t_refill = t;
                if (budget < 1.0) {
                    double need = (1.0 - budget) * 1000.0 / (double)cfg.rate;
                    nap = need >= 1 ? (long)need : 1;
                    break;
                }
            }
            struct probe p;
            build(nextidx, &p);
            nextidx++;
            if (cfg.resume && rset_has(p.url)) {
                done++;
                nskip++;
                continue;
            }
            if (cfg.rate) budget -= 1.0;
            win_n++;
            if (spawn(&p)) {
                nextidx--;
                fatal = 1;
                break;
            }
        }

        int64_t t = nowms();
        if (t - t_report >= REPORTMS) {
            t_report = t;
            double pps = (double)win_n * 1000.0 / (double)(t - win_start);
            double left = (double)(total - nextidx);
            say("[live %d] %llu/%llu, %llu vuln, %llu patched, %llu err, %.0f/s, eta %.0fs\n",
                (int)nlive, (unsigned long long)done, (unsigned long long)total,
                (unsigned long long)nvuln, (unsigned long long)npatch,
                (unsigned long long)nerr, pps, pps > 0 ? left / pps : 0.0);
            win_start = t;
            win_n = 0;
        }

        struct timespec ts = { .tv_sec = nap / 1000, .tv_nsec = nap % 1000 * 1000000L };
        if (sigtimedwait(&set, NULL, &ts) == SIGINT) stopping = 1;
    }

    int64_t ms = nowms() - t_start;
    double pps = ms > 0 ? (double)done * 1000.0 / (double)ms : 0;
    if (nskip) say("resume: %llu targets skipped\n", (unsigned long long)nskip);
    say("%llu targets, %llu vuln, %llu patched, %llu err, %lld ms, %.1f/s%s\n",
        (unsigned long long)done, (unsigned long long)nvuln,
        (unsigned long long)npatch, (unsigned long long)nerr,
        (long long)ms, pps, stopping ? " (interrupted)" : "");
    sigprocmask(SIG_SETMASK, &old, NULL);
    if (cfg.outfd > 0) close(cfg.outfd);
    for (size_t i = 0; i < nsrc; i++) free(srcs[i].url);
    free(srcs);
    if (rtab) {
        for (size_t i = 0; i <= rmask; i++) free(rtab[i]);
        free(rtab);
    }
    if (fatal) return 1;
    return stopping ? 130 : 0;
}
