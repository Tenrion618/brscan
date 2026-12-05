/*
 * brscan scan - probe targets and write one verdict per target.
 *
 * Two shapes of target are supported. An explicit URL, or an IPv4 range whose
 * addresses are turned into http://IP:PORT/oob?force=1. Ranges stay compact:
 * one source entry holds 2^32 addresses, nothing is expanded up front.
 *
 * Each target runs in a long-lived worker. The decoder is held by the worker
 * process, so a vulnerable stream that walks off the ring buffer kills one
 * worker and the parent respawns it. The verdict is the decoded length: a
 * patched decoder stops at 5 098 with code -17, a vulnerable one dies around
 * there, and a leak that reaches the full 8 391 286-byte read is enough on its
 * own.
 *
 *   brscan scan targets.txt [-o f.jsonl] [--resume] [--rate n] [-c n]
 *   brscan scan --country RU,DE [--world] [--exclude f] [--rate n]
 *   brscan scan --mode clients|services
 *
 * The parent owns output and the resume set. Workers only report a result over
 * a seqpacket socket, so a crash cannot lose a line or interleave JSON.
 */
#define _GNU_SOURCE
#include "scan.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DEFCONC    256
#define MAXCONC    4096
#define DEFTIMEOUT 10
#define VULNLEN    8391286L
#define VULNTOL    4096L
#define VULNMIN    (VULNLEN - VULNTOL)
#define PATCHED    5098L
#define PATCHTOL   64L
#define CRASH_MIN  5000L
#define ERR_STALL  (-100)
#define REPORTMS   2000
#define URLMAX     2048
#define HOSTMAX    300
#define REQMAX     1400
#define INBUF      (128 * 1024)
#define TOKENCAP   10.0
#define ZONEBASE   "https://www.ipdeny.com/ipblocks/data/countries/"
#define ZONEALL    ZONEBASE "all-zones.tar.gz"

enum { V_ERR = 0, V_VULN = 1, V_PATCH = 2 };
enum { SRC_URL, SRC_RANGE };
enum { MODE_SERVERS, MODE_CLIENTS, MODE_SERVICES };
#define EPOLL_SIG 0xffffffffffffffffULL

struct src {
    int kind;
    char *url;
    uint32_t lo, hi;
    uint16_t port;
    uint64_t start;
    uint64_t n;
};

struct cfg {
    const char *out;
    const char *zone_dir;
    const char *contact;
    int outfd;
    int conc;
    int timeout;
    int rate;
    int port;
    int resume;
    int mode;
    int refresh;
    int private_ok;
    int authorized;
    int dry_run;
    int full;
    uint64_t seed;
    uint64_t cfrom, cto;
};

struct probe {
    char url[URLMAX];
    char host[HOSTMAX];
    char target[HOSTMAX];
    int port;
};

struct task {
    uint64_t idx;
    struct probe p;
};

struct result {
    uint64_t idx;
    int verdict;
    int code;
    long decoded;
};

struct cidr {
    uint32_t lo, hi;
};

struct worker {
    pid_t pid;
    int sock;
    uint64_t cur;
    int64_t cur_ms;
    int busy;
};

static struct src *srcs;
static size_t nsrc, capsrc;
static struct cidr *excl;
static size_t nexcl, capexcl;
static uint64_t total, nextidx, done, nvuln, npatch, nerr, nskip, nloaded;
static uint64_t map_mask;
static int map_bits;
static int nlive, stopping, fatal;
static struct cfg cfg = {
    .conc = DEFCONC, .timeout = DEFTIMEOUT, .port = 80,
    .mode = MODE_SERVERS, .outfd = -1
};
static struct worker *wrk;

void scan_set_full(int on) {
    cfg.full = on ? 1 : 0;
}

/* --------------------------------- utils --------------------------------- */

static int64_t nowms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void say(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0) (void)!write(2, buf, (size_t)n < sizeof buf ? (size_t)n : sizeof buf - 1);
}

static int full_write(int fd, const void *buf, size_t n) {
    const char *p = buf;
    while (n) {
        ssize_t r = write(fd, p, n);
        if (r > 0) {
            p += r;
            n -= (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int numval(const char *s, int lo, int hi, int dflt) {
    if (!s || !*s) return dflt;
    char *e;
    errno = 0;
    long v = strtol(s, &e, 10);
    if (errno || e == s || *e || v < lo || v > hi) {
        say("bad value \"%.40s\", expected %d..%d\n", s, lo, hi);
        return -1;
    }
    return (int)v;
}

static uint64_t hashstr(const char *s) {
    uint64_t h = 1469598103934665603ULL;
    for (; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 1099511628211ULL;
    }
    return h ? h : 1;
}

static void local_ip(char *buf, size_t cap) {
    struct ifaddrs *ifas, *a;
    snprintf(buf, cap, "192.168.1.1");
    if (getifaddrs(&ifas)) return;
    for (a = ifas; a; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET) continue;
        if (a->ifa_flags & IFF_LOOPBACK) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)a->ifa_addr;
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, cap)) break;
    }
    freeifaddrs(ifas);
}

/* ------------------------------- resume set ------------------------------ */

static uint64_t *rtab;
static size_t rmask;

static void rset_add(uint64_t h) {
    if (!rtab) return;
    for (size_t k = 0; k < 32; k++) {
        size_t i = (h + k) & rmask;
        if (!rtab[i]) { rtab[i] = h; return; }
        if (rtab[i] == h) return;
    }
}

static int rset_has(uint64_t h) {
    if (!rtab) return 0;
    for (size_t k = 0; k < 32; k++) {
        size_t i = (h + k) & rmask;
        if (!rtab[i]) return 0;
        if (rtab[i] == h) return 1;
    }
    return 0;
}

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
    while (getline(&line, &cap, f) > 0) want++;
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
    while (getline(&line, &cap, f) > 0) {
        char *p = strstr(line, "\"url\":\"");
        if (!p) continue;
        p += 7;
        char *e = strchr(p, '"');
        if (!e) continue;
        *e = 0;
        unescape(p);
        rset_add(hashstr(p));
        nloaded++;
    }
    free(line);
    fclose(f);
    return 0;
}

/* ------------------------------- exclusions ------------------------------ */

static void add_excl(uint32_t lo, uint32_t hi) {
    if (nexcl == capexcl) {
        size_t cap = capexcl ? capexcl * 2 : 64;
        struct cidr *e = realloc(excl, cap * sizeof *e);
        if (!e) { fatal = 1; return; }
        excl = e;
        capexcl = cap;
    }
    excl[nexcl].lo = lo;
    excl[nexcl].hi = hi;
    nexcl++;
}

static int cidr_cmp(const void *a, const void *b) {
    const struct cidr *x = a, *y = b;
    if (x->lo != y->lo) return x->lo < y->lo ? -1 : 1;
    if (x->hi != y->hi) return x->hi < y->hi ? -1 : 1;
    return 0;
}

static const struct cidr bogons[] = {
    { 0x00000000u, 0x00ffffffu }, { 0x0a000000u, 0x0affffffu },
    { 0x64400000u, 0x647fffffu }, { 0x7f000000u, 0x7fffffffu },
    { 0xa9fe0000u, 0xa9feffffu }, { 0xac100000u, 0xac1fffffu },
    { 0xc0000000u, 0xc00000ffu }, { 0xc0000200u, 0xc00002ffu },
    { 0xc0586300u, 0xc05863ffu }, { 0xc0a80000u, 0xc0a8ffffu },
    { 0xc6120000u, 0xc613ffffu }, { 0xc6336400u, 0xc63364ffu },
    { 0xcb007100u, 0xcb0071ffu }, { 0xe0000000u, 0xefffffffu },
    { 0xf0000000u, 0xffffffffu },
};

static void add_bogons(void) {
    for (size_t i = 0; i < sizeof bogons / sizeof *bogons; i++)
        add_excl(bogons[i].lo, bogons[i].hi);
}

static int parse_cidr(const char *s, uint32_t *lo, uint32_t *hi) {
    char ip[64];
    const char *slash = strchr(s, '/');
    if (!slash || (size_t)(slash - s) >= sizeof ip) return -1;
    memcpy(ip, s, (size_t)(slash - s));
    ip[slash - s] = 0;
    char *end;
    errno = 0;
    long bits = strtol(slash + 1, &end, 10);
    if (errno || end == slash + 1 || *end || bits < 0 || bits > 32) return -1;
    struct in_addr a;
    if (inet_pton(AF_INET, ip, &a) != 1) return -1;
    uint32_t mask = bits ? 0xffffffffu << (32 - bits) : 0;
    uint32_t v = ntohl(a.s_addr) & mask;
    *lo = v;
    *hi = v | ~mask;
    return 0;
}

static int load_exclusions(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return -1; }
    char *line = NULL;
    size_t cap = 0;
    long no = 0;
    int rc = 0;
    while (getline(&line, &cap, f) > 0) {
        no++;
        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (!*s || *s == '#') continue;
        char *e = s + strlen(s);
        while (e > s && strchr(" \t\r\n", e[-1])) e--;
        *e = 0;
        uint32_t lo, hi;
        if (parse_cidr(s, &lo, &hi)) {
            say("exclude line %ld: cannot parse \"%.60s\"\n", no, s);
            rc = -1;
            continue;
        }
        add_excl(lo, hi);
    }
    free(line);
    fclose(f);
    return rc;
}

/* -------------------------------- targets -------------------------------- */

static int add_src(int kind, const char *url, uint32_t lo, uint32_t hi, int port) {
    if (total > (1ull << 33)) {
        say("too many targets, split the list\n");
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

static void add_range_split(uint32_t lo, uint32_t hi, int port) {
    uint32_t cur = lo;
    for (size_t i = 0; i < nexcl && cur <= hi; i++) {
        if (excl[i].hi < cur) continue;
        if (excl[i].lo > hi) break;
        if (excl[i].lo > cur) add_src(SRC_RANGE, NULL, cur, excl[i].lo - 1, port);
        if (excl[i].hi == 0xffffffffu) return;
        if (excl[i].hi >= cur) cur = excl[i].hi + 1;
    }
    if (cur <= hi) add_src(SRC_RANGE, NULL, cur, hi, port);
}

static struct src *src_of(uint64_t idx) {
    size_t lo = 0, hi = nsrc - 1;
    while (lo < hi) {
        size_t mid = lo + (hi - lo + 1) / 2;
        if (srcs[mid].start <= idx) lo = mid;
        else hi = mid - 1;
    }
    return &srcs[lo];
}

static int add_range(const char *s) {
    char buf[128];
    size_t sl = strlen(s);
    if (sl > sizeof buf - 1) sl = sizeof buf - 1;
    memcpy(buf, s, sl);
    buf[sl] = 0;

    int port = 0;
    for (char *c = strchr(buf, ':'); c; c = strchr(buf, ':')) {
        char *d = c + 1;
        while (*d >= '0' && *d <= '9') d++;
        if (d == c + 1 || !(*d == 0 || *d == '-' || *d == '/' || *d == ':')) return -1;
        int p = numval(c + 1, 1, 65535, 0);
        if (p < 0) return -1;
        if (port && p != port) return -1;
        port = p;
        memmove(c, d, strlen(d) + 1);
    }
    if (!port) port = cfg.port;

    uint32_t lo, hi;
    char *dash = strchr(buf, '-');
    if (strchr(buf, '/')) {
        if (parse_cidr(buf, &lo, &hi)) return -1;
    } else if (dash) {
        struct in_addr a, b;
        *dash = 0;
        if (inet_pton(AF_INET, buf, &a) != 1 || inet_pton(AF_INET, dash + 1, &b) != 1)
            return -1;
        lo = ntohl(a.s_addr);
        hi = ntohl(b.s_addr);
        if (lo > hi) return -1;
    } else {
        struct in_addr a;
        if (inet_pton(AF_INET, buf, &a) != 1) return -1;
        lo = hi = ntohl(a.s_addr);
    }
    add_range_split(lo, hi, port);
    return 0;
}

static int add_ipv6_url(const char *addr, int port) {
    char url[URLMAX];
    snprintf(url, sizeof url, "http://[%s]:%u/oob?force=1", addr, port ? port : 80);
    return add_src(SRC_URL, url, 0, 0, 80);
}

static int hostname_ok(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > 253) return 0;

    size_t label = 0;
    int alpha = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '.') {
            if (!label || s[i - 1] == '-') return 0;
            label = 0;
            continue;
        }
        if (ch == '-') {
            if (!label) return 0;
            label++;
            continue;
        }
        if (!isalnum(ch)) return 0;
        if (isalpha(ch)) alpha = 1;
        if (++label > 63) return 0;
    }
    if (!label || s[n - 1] == '-') return 0;
    return alpha;
}

static int add_host(const char *s) {
    char host[256], url[URLMAX];
    size_t hl = strlen(s);
    int port = cfg.port ? cfg.port : 80;

    const char *colon = strrchr(s, ':');
    if (colon) {
        if (strchr(s, ':') != colon) return -1;
        char *end = NULL;
        long p = strtol(colon + 1, &end, 10);
        if (end == colon + 1 || *end || p < 1 || p > 65535) return -1;
        port = (int)p;
        hl = (size_t)(colon - s);
    }
    if (!hl || hl >= sizeof host) return -1;
    memcpy(host, s, hl);
    host[hl] = 0;
    if (!hostname_ok(host)) return -1;

    snprintf(url, sizeof url, "http://%s:%d/oob?force=1", host, port);
    return add_src(SRC_URL, url, 0, 0, 80);
}

static int add_plain(const char *s) {
    struct in6_addr a6;
    char addr[128];
    size_t al;

    if (*s == '[') {
        const char *rb = strchr(s, ']');
        if (!rb) return -1;
        al = (size_t)(rb - s - 1);
        if (!al || al >= sizeof addr) return -1;
        memcpy(addr, s + 1, al);
        addr[al] = 0;
        if (inet_pton(AF_INET6, addr, &a6) != 1) return -1;
        int port = cfg.port ? cfg.port : 80;
        const char *after = rb + 1;
        if (*after == ':') {
            char *e;
            long p = strtol(after + 1, &e, 10);
            if (e == after + 1 || *e || p < 1 || p > 65535) return -1;
            port = (int)p;
        } else if (*after) {
            return -1;
        }
        return add_ipv6_url(addr, port);
    }

    if (inet_pton(AF_INET6, s, &a6) == 1)
        return add_ipv6_url(s, cfg.port ? cfg.port : 80);
    if (strchr(s, '/') && strchr(s, ':') && inet_pton(AF_INET6, s, &a6) != 1) {
        say("IPv6 CIDR is not supported; list the addresses instead\n");
        return -1;
    }
    if (add_range(s) == 0) return 0;
    return add_host(s);
}

static int add_line(const char *line) {
    char buf[URLMAX], out[URLMAX];
    snprintf(buf, sizeof buf, "%s", line);
    size_t bl = strlen(buf);
    while (bl && strchr(" \t\r\n", buf[bl - 1])) buf[--bl] = 0;
    char *s = buf;
    while (*s == ' ' || *s == '\t') s++;
    if (!*s) return 0;
    if (strncasecmp(s, "http://", 7)) return add_plain(s);

    s += 7;
    char host[HOSTMAX];
    const char *path;
    size_t hl;
    if (*s == '[') {
        const char *rb = strchr(s, ']');
        if (!rb) return -1;
        const char *after = rb + 1;
        if (*after == ':') {
            char *e;
            long p = strtol(after + 1, &e, 10);
            if (e == after + 1 || p < 1 || p > 65535) return -1;
            while (*e && *e != '/' && *e != '?') e++;
            path = e;
            hl = (size_t)(rb - s) + 1;
        } else {
            hl = (size_t)(rb - s) + 1;
            path = after;
        }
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
        if (!strstr(out, "force=")) snprintf(out + strlen(out),
            sizeof out - strlen(out), "&force=1");
    } else {
        snprintf(out, sizeof out, "http://%s%s?force=1", host, path);
    }
    return add_src(SRC_URL, out, 0, 0, 80);
}

static int src_cmp(const void *a, const void *b) {
    const struct src *x = a, *y = b;
    if (x->lo != y->lo) return x->lo < y->lo ? -1 : 1;
    if (x->hi != y->hi) return x->hi < y->hi ? -1 : 1;
    if (x->port != y->port) return x->port < y->port ? -1 : 1;
    return 0;
}

/*
 * Overlapping country zones are common. Merge ranges before the run so one
 * address never costs two 23 MB probes.
 */
static void normalize_sources(void) {
    if (!nsrc) return;
    size_t nurl = 0, nrange = 0;
    for (size_t i = 0; i < nsrc; i++)
        if (srcs[i].kind == SRC_URL) nurl++; else nrange++;

    struct src *r = calloc(nrange ? nrange : 1, sizeof *r);
    if (!r) return;
    size_t k = 0;
    for (size_t i = 0; i < nsrc; i++)
        if (srcs[i].kind == SRC_RANGE) r[k++] = srcs[i];
    qsort(r, k, sizeof *r, src_cmp);

    size_t m = 0;
    for (size_t i = 0; i < k; i++) {
        if (m && r[m - 1].port == r[i].port && r[i].lo <= r[m - 1].hi) {
            if (r[i].hi > r[m - 1].hi) r[m - 1].hi = r[i].hi;
            continue;
        }
        if (m != i) r[m++] = r[i]; else m++;
    }

    struct src *all = calloc(nurl + m ? nurl + m : 1, sizeof *all);
    if (!all) { free(r); return; }
    k = 0;
    for (size_t i = 0; i < nsrc; i++)
        if (srcs[i].kind == SRC_URL) all[k++] = srcs[i];
    for (size_t i = 0; i < m; i++) all[k++] = r[i];

    uint64_t at = 0;
    for (size_t i = 0; i < k; i++) {
        all[i].start = at;
        all[i].n = all[i].kind == SRC_URL ? 1 :
            (uint64_t)all[i].hi - all[i].lo + 1;
        at += all[i].n;
    }
    free(srcs);
    srcs = all;
    nsrc = k;
    capsrc = k;
    total = at;
    free(r);
}

static int load_list(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return -1; }
    char *line = NULL;
    size_t cap = 0;
    long no = 0;
    int rc = 0;
    while (getline(&line, &cap, f) > 0) {
        no++;
        if (line[0] == '#' || line[0] == '\n') continue;
        if (add_line(line)) {
            say("line %ld: cannot parse \"%.60s\"\n", no, line);
            rc = -1;
        }
    }
    free(line);
    fclose(f);
    return rc;
}

static int load_zone_file(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return -1; }
    char *line = NULL;
    size_t cap = 0;
    int rc = 0;
    while (getline(&line, &cap, f) > 0) {
        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (!*s || *s == '#') continue;
        char *e = s + strlen(s);
        while (e > s && strchr(" \t\r\n", e[-1])) e--;
        *e = 0;
        if (add_range(s)) {
            say("zone %s: cannot parse \"%.60s\"\n", path, s);
            rc = -1;
        }
    }
    free(line);
    fclose(f);
    return rc;
}

static int run_cmd(char *const av[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (!pid) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, 1);
            dup2(devnull, 2);
            close(devnull);
        }
        execvp(av[0], av);
        _exit(127);
    }
    int st;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) ;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void mkdir_p(const char *path) {
    char buf[PATH_MAX];
    snprintf(buf, sizeof buf, "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir(buf, 0755) && errno != EEXIST) return;
        *p = '/';
    }
    (void)!mkdir(buf, 0755);
}

static const char *zone_dir(void) {
    if (cfg.zone_dir) return cfg.zone_dir;
    const char *home = getenv("HOME");
    static char buf[512];
    if (home) snprintf(buf, sizeof buf, "%s/.cache/brscan/zones", home);
    else snprintf(buf, sizeof buf, "brscan-zones");
    return buf;
}

static int fetch_file(const char *url, const char *path, int timeout) {
    char t[16], cmd[64];
    snprintf(t, sizeof t, "%d", timeout);
    snprintf(cmd, sizeof cmd, "--max-time=%s", t);
    char *av[] = { (char *)"curl", (char *)"-fsSL", cmd, (char *)url,
                   (char *)"-o", (char *)path, NULL };
    int rc = run_cmd(av);
    if (rc) say("cannot download %s (curl exit %d)\n", url, rc);
    return rc;
}

static int zone_available(const char *path) {
    struct stat st;
    return !stat(path, &st) && st.st_size > 0;
}

static int ensure_zone(const char *cc, char *path, size_t cap) {
    snprintf(path, cap, "%s/%s.zone", zone_dir(), cc);
    if (!cfg.refresh && zone_available(path)) return 0;
    char url[512];
    snprintf(url, sizeof url, ZONEBASE "%s.zone", cc);
    return fetch_file(url, path, 30);
}

static int load_countries(const char *list, int world) {
    const char *dir = zone_dir();
    mkdir_p(dir);
    if (world) {
        char arc[512];
        snprintf(arc, sizeof arc, "%s/all-zones.tar.gz", dir);
        if (cfg.refresh || !zone_available(arc)) {
            if (fetch_file(ZONEALL, arc, 120)) return -1;
            char *av[] = { (char *)"tar", (char *)"-xzf", arc, (char *)"-C",
                           (char *)dir, NULL };
            if (run_cmd(av)) {
                say("cannot unpack %s, install tar or fetch %s by hand\n", arc, ZONEALL);
                return -1;
            }
        }
        DIR *d = opendir(dir);
        if (!d) { perror(dir); return -1; }
        struct dirent *de;
        int rc = 0;
        while ((de = readdir(d))) {
            size_t l = strlen(de->d_name);
            if (l < 6 || strcmp(de->d_name + l - 5, ".zone")) continue;
            char path[512];
            snprintf(path, sizeof path, "%s/%s", dir, de->d_name);
            if (load_zone_file(path)) rc = -1;
        }
        closedir(d);
        return rc;
    }

    char copy[512], *p;
    snprintf(copy, sizeof copy, "%s", list);
    int rc = 0;
    for (p = strtok(copy, ","); p; p = strtok(NULL, ",")) {
        char cc[8];
        size_t l = strlen(p);
        if (l != 2 || !((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) ||
            !((p[1] >= 'a' && p[1] <= 'z') || (p[1] >= 'A' && p[1] <= 'Z'))) {
            say("bad country code \"%.20s\"\n", p);
            return -1;
        }
        cc[0] = (char)tolower((unsigned char)p[0]);
        cc[1] = (char)tolower((unsigned char)p[1]);
        cc[2] = 0;
        char path[512];
        if (ensure_zone(cc, path, sizeof path)) {
            say("fetch %s by hand, then rerun with --zone-dir\n", ZONEBASE);
            return -1;
        }
        if (load_zone_file(path)) rc = -1;
    }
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

    const char *as = p->url + 7;
    size_t al = strcspn(as, "/?");
    if (al >= sizeof p->host) al = sizeof p->host - 1;
    memcpy(p->host, as, al);
    p->host[al] = 0;

    size_t he = al;
    char *colon = *p->host == '[' ? strstr(p->host, "]:") : strchr(p->host, ':');
    p->port = 80;
    if (colon) {
        int off = *colon == ']' ? 2 : 1;
        if (colon[off]) p->port = numval(colon + off, 1, 65535, 80);
        he = (size_t)(colon - p->host) + (size_t)(*colon == ']');
    }
    if (he > 1 && p->host[0] == '[' && p->host[he - 1] == ']') {
        memcpy(p->target, p->host + 1, he - 2);
        p->target[he - 2] = 0;
    } else {
        size_t n = he < sizeof p->target ? he : sizeof p->target - 1;
        memcpy(p->target, p->host, n);
        p->target[n] = 0;
    }
    if (p->port < 1 || p->port > 65535) p->port = 80;
}

/*
 * A sequential counter would walk subnets in order and look like a sweep.
 * The low bits of an odd multiply plus xorshifts are a bijection on 2^k, so
 * cycle walking gives a uniform permutation of [0,total) without a table.
 * Shards take disjoint counter ranges; all of them must use the same seed.
 */
static uint64_t permute(uint64_t x) {
    x &= map_mask;
    x = (x * 0x9e3779b97f4a7c15ULL) & map_mask;
    if (map_bits > 1) x ^= x >> 1;
    if (map_bits > 3) x ^= x >> 3;
    x = (x * 0xbf58476d1ce4e5b9ULL) & map_mask;
    if (map_bits > 2) x ^= x >> 2;
    return (x + cfg.seed) & map_mask;
}

static uint64_t mapidx(uint64_t c) {
    uint64_t x = permute(c) & map_mask;
    while (x >= total) x = permute(x) & map_mask;
    return x;
}

/* -------------------------------- the probe ------------------------------ */

static int g_sock = -1;
static struct result *g_cur;
static long leaked;

static void send_result(void) {
    if (g_sock >= 0 && g_cur)
        (void)!send(g_sock, g_cur, sizeof *g_cur, MSG_NOSIGNAL | MSG_DONTWAIT);
}

static void on_crash(int sig) {
    (void)sig;
    if (!g_cur) _exit(1);
    g_cur->decoded = leaked;
    g_cur->verdict = leaked < CRASH_MIN ? V_ERR : V_VULN;
    g_cur->code = 0;
    send_result();
    _exit(0);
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
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1 || inet_pton(AF_INET6, host, &a6) == 1)
        hints.ai_flags = AI_NUMERICHOST;
    if (getaddrinfo(host, ps, &hints, &ai)) {
        if (getenv("BRSCAN_DEBUG")) say("dial %s: getaddrinfo failed\n", host);
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *a = ai; a && fd < 0; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        int r = connect(fd, a->ai_addr, a->ai_addrlen);
        if (!r) break;
        if (getenv("BRSCAN_DEBUG")) say("dial %s: connect %d errno %d\n", host, r, errno);
        if (errno == EINPROGRESS && !wait_ev(fd, POLLOUT, dl)) {
            int err = 0;
            socklen_t el = sizeof err;
            if (!getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) && !err) break;
            if (getenv("BRSCAN_DEBUG")) say("dial %s: so_error %d\n", host, err);
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(ai);
    return fd;
}

struct in {
    int fd;
    unsigned char *buf;
    size_t pos, len;
    int64_t dl;
};

static int fill(struct in *in) {
    if (in->pos < in->len) return 0;
    for (;;) {
        ssize_t r = read(in->fd, in->buf, INBUF);
        if (r > 0) {
            in->pos = 0;
            in->len = (size_t)r;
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

static int feed(BrotliDecoderState *st, const unsigned char *in, size_t n,
                long *decoded, int *code) {
    static unsigned char out[65536];
    size_t off = 0, prev_off = (size_t)-1;
    int stalled = 0;
    for (;;) {
        size_t in_avail = n - off, out_avail = sizeof out;
        const unsigned char *ip = in + off;
        unsigned char *op = out;
        BrotliDecoderResult r = BrotliDecoderDecompressStream(
            st, &in_avail, &ip, &out_avail, &op, NULL);
        off = n - in_avail;
        if (r == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT &&
            out_avail == sizeof out && off == prev_off) {
            if (++stalled > 8) {
                *code = ERR_STALL;
                return 1;
            }
        } else {
            stalled = 0;
        }
        prev_off = off;
        *decoded += (long)(sizeof out - out_avail);
        leaked = *decoded;
        if (r == BROTLI_DECODER_RESULT_ERROR) {
            *code = BrotliDecoderGetErrorCode(st);
            return 1;
        }
        if (r == BROTLI_DECODER_RESULT_SUCCESS) return 1;
        if (!cfg.full && *decoded >= VULNMIN) return 1;
        if (cfg.full && *decoded > VULNLEN + 1000000) return 1;
        if (r == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT && out_avail < sizeof out)
            continue;
        if (off == n) return 0;
    }
}

static int read_body(struct in *in, BrotliDecoderState *st, int chunked,
                     long clen, long *decoded, int *code) {
    char line[160];
    int ended = 0;
    for (;;) {
        if (chunked) {
            if (read_line(in, line, sizeof line) < 0) return -1;
            char *e;
            errno = 0;
            long size = strtol(line, &e, 16);
            if (errno || e == line || size < 0) return -1;
            if (!size) {
                while (read_line(in, line, sizeof line) > 0) ;
                ended = 1;
                break;
            }
            while (size > 0) {
                if (in->pos == in->len && fill(in)) return -1;
                size_t take = in->len - in->pos;
                if (take > (size_t)size) take = (size_t)size;
                int stop = feed(st, in->buf + in->pos, take, decoded, code);
                in->pos += take;
                size -= (long)take;
                if (stop) { ended = 1; break; }
            }
            if (ended) break;
            if (read_line(in, line, sizeof line) < 0) return -1;
        } else if (clen >= 0) {
            if (!clen) { ended = 1; break; }
            if (in->pos == in->len && fill(in)) return -1;
            size_t take = in->len - in->pos;
            if (take > (size_t)clen) take = (size_t)clen;
            int stop = feed(st, in->buf + in->pos, take, decoded, code);
            in->pos += take;
            clen -= (long)take;
            if (stop) { ended = 1; break; }
        } else {
            if (fill(in)) { ended = 1; break; }
            size_t have = in->len - in->pos;
            if (feed(st, in->buf + in->pos, have, decoded, code)) { ended = 1; break; }
            in->pos = in->len;
        }
    }
    return ended ? 0 : -1;
}

static void probe_one(const struct probe *p, struct result *r) {
    int64_t dl = nowms() + (int64_t)cfg.timeout * 1000;
    const char *why = "decoder";
    unsigned char *buf = malloc(INBUF);
    if (!buf) return;                       /* stays error */
    BrotliDecoderState *st = BrotliDecoderCreateInstance(NULL, NULL, NULL);
    if (!st) { free(buf); return; }
    leaked = 0;

    char path[URLMAX], req[REQMAX];
    const char *slash = strchr(p->url + 7, '/');
    snprintf(path, sizeof path, "%s", slash ? slash : "/oob?force=1");
    int rl = snprintf(req, sizeof req,
        "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: brscan/%s (%s)\r\n"
        "Accept-Encoding: br\r\nConnection: close\r\n\r\n",
        path, p->host, BRSCAN_VERSION, cfg.contact ? cfg.contact : "no-contact");
    if (rl <= 0 || (size_t)rl >= sizeof req) { why = "request"; goto done; }

    int fd = dial(p->target, p->port, dl);
    if (fd < 0) { why = "connect"; goto done; }
    if (send(fd, req, (size_t)rl, MSG_NOSIGNAL) != rl) {
        why = "send"; close(fd); goto done;
    }

    struct in in = { .fd = fd, .buf = buf, .pos = 0, .len = 0, .dl = dl };
    char line[512];
    if (read_line(&in, line, sizeof line) < 0) {
        why = "status"; close(fd); goto done;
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
    if (status != 200 || (!chunked && clen < 0)) {
        why = "headers"; close(fd); goto done;
    }
    if (read_body(&in, st, chunked, clen, &r->decoded, &r->code)) why = "body";
    close(fd);

    if (r->decoded >= VULNMIN) r->verdict = V_VULN;
    else if (r->code == BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH ||
             (r->code == 0 &&
              r->decoded >= PATCHED - PATCHTOL && r->decoded <= PATCHED + PATCHTOL))
        r->verdict = V_PATCH;
done:
    if (getenv("BRSCAN_DEBUG") && r->verdict == V_ERR)
        say("%s: %s (decoded %ld, code %d)\n", p->host, why, r->decoded, r->code);
    BrotliDecoderDestroyInstance(st);
    free(buf);
    leaked = r->decoded;
}

/* -------------------------------- the pool ------------------------------- */

static void worker_main(int sock) {
    g_sock = sock;
    static char altstack[65536];
    stack_t ss = { .ss_sp = altstack, .ss_size = sizeof altstack };
    sigaltstack(&ss, NULL);
    struct sigaction act;
    memset(&act, 0, sizeof act);
    act.sa_handler = on_crash;
    act.sa_flags = SA_ONSTACK | SA_NODEFER | SA_RESETHAND | SA_RESTART;
    sigaction(SIGSEGV, &act, NULL);
    sigaction(SIGBUS, &act, NULL);
    signal(SIGPIPE, SIG_IGN);

    for (;;) {
        struct task t;
        ssize_t n = recv(sock, &t, sizeof t, MSG_WAITALL);
        if (n != (ssize_t)sizeof t) break;
        struct result r;
        memset(&r, 0, sizeof r);
        r.idx = t.idx;
        g_cur = &r;
        probe_one(&t.p, &r);
        if (send(sock, &r, sizeof r, MSG_NOSIGNAL) != (ssize_t)sizeof r) break;
        g_cur = NULL;
    }
    _exit(0);
}

static int spawn_worker(int slot, int epfd) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv)) return -1;
    int sz = 1 << 20;
    (void)!setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
    (void)!setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);

    pid_t pid = fork();
    if (pid < 0) {
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    if (!pid) {
        close(sv[0]);
        worker_main(sv[1]);
    }
    close(sv[1]);
    wrk[slot].pid = pid;
    wrk[slot].sock = sv[0];
    wrk[slot].busy = 0;
    wrk[slot].cur = 0;
    struct epoll_event ev;
    memset(&ev, 0, sizeof ev);
    ev.events = EPOLLIN;
    ev.data.u64 = (uint64_t)slot;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, sv[0], &ev)) return -1;
    nlive++;
    return 0;
}

static void free_all(void) {
    for (size_t i = 0; i < nsrc; i++) free(srcs[i].url);
    free(srcs);
    srcs = NULL;
    nsrc = capsrc = 0;
    free(excl);
    excl = NULL;
    nexcl = capexcl = 0;
    free(rtab);
    rtab = NULL;
}

static void json_escape(const char *s, char *out, size_t cap) {
    size_t o = 0;
    for (; *s && o + 7 < cap; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '"' || ch == '\\') {
            out[o++] = '\\';
            out[o++] = (char)ch;
        } else if (ch == '\n') {
            out[o++] = '\\';
            out[o++] = 'n';
        } else if (ch == '\r') {
            out[o++] = '\\';
            out[o++] = 'r';
        } else if (ch == '\t') {
            out[o++] = '\\';
            out[o++] = 't';
        } else if (ch < 0x20) {
            o += (size_t)snprintf(out + o, cap - o, "\\u%04x", (unsigned)ch);
        } else {
            out[o++] = (char)ch;
        }
    }
    out[o] = 0;
}

static void print_result(const struct result *r, int slot) {
    struct probe p;
    build(r->idx, &p);
    int ms = (int)(nowms() - wrk[slot].cur_ms);
    const char *name = r->verdict == V_VULN ? "vuln" :
                       r->verdict == V_PATCH ? "patched" : "error";
    say("%s %s %d\n", p.host, name, ms);

    if (cfg.outfd > 0) {
        char js[4 * URLMAX + 512], esc[3 * URLMAX], ehost[2 * HOSTMAX];
        json_escape(p.url, esc, sizeof esc);
        json_escape(p.host, ehost, sizeof ehost);
        int n = snprintf(js, sizeof js,
            "{\"host\":\"%s\",\"url\":\"%s\",\"verdict\":\"%s\",\"ms\":%d,"
            "\"len\":%ld,\"err\":%d,\"full\":%d}\n",
            ehost, esc, name, ms, r->decoded, r->code, cfg.full);
        if (n > 0 && (size_t)n < sizeof js &&
            full_write(cfg.outfd, js, (size_t)n) < 0) fatal = 1;
    }
    if (cfg.resume) rset_add(hashstr(p.url));

    done++;
    if (r->verdict == V_VULN) nvuln++;
    else if (r->verdict == V_PATCH) npatch++;
    else nerr++;
    wrk[slot].busy = 0;
    wrk[slot].cur = 0;
}

/* --------------------------------- guidance ------------------------------ */

static int mode_clients(void) {
    char ip[64];
    local_ip(ip, sizeof ip);
    say("clients: browser and device targets cannot be discovered by IP scan.\n"
        "  They do not listen on a port; they have to open a link.\n"
        "  1. ./brscan serve --bind 0.0.0.0 --port 8088\n"
        "  2. on the device open http://%s:8088/\n"
        "  3. tap \"Run probe\", then open http://%s:8088/stats\n"
        "  advisory: https://support.apple.com/en-us/149715\n"
        "  PoC: https://github.com/MchinaMd57764/CVE-2026-111497-PoC\n", ip, ip);
    return 0;
}

static int mode_services(void) {
    say("services: a remote decoder cannot be judged from the outside.\n"
        "  The trigger needs stage1 to be fully consumed before stage2 arrives,\n"
        "  and the crash happens inside the peer's address space. A POST body\n"
        "  does not reproduce that framing and gives no verdict.\n"
        "  For an authorized local test use:\n"
        "    https://github.com/MchinaMd57764/CVE-2026-111497-PoC\n"
        "    https://github.com/SKVLENT/iOS27-Research-Exploits\n"
        "  To check your own brscan instances, use --mode servers.\n");
    return 0;
}

static void usage(void) {
    say("brscan scan - find endpoints serving the CVE-2026-111497 stream\n"
        "\n"
        "modes:\n"
        "  --mode servers    probe brscan endpoints (default)\n"
        "  --mode clients    device/browser testing: prints a link and steps\n"
        "  --mode services   third-party decoders: prints PoC links and limits\n"
        "\n"
        "targets (servers mode):\n"
        "  scan <file>             URLs or IPv4 addresses, CIDRs and ranges\n"
        "  --country CC[,CC]       ipdeny zones, e.g. RU,DE,US\n"
        "  --world                 every ipdeny country zone\n"
        "  --exclude <file>        CIDRs to skip, one per line\n"
        "  --zone-dir <dir>        zone cache (default $HOME/.cache/brscan/zones)\n"
        "  --refresh-zones         re-download cached zones\n"
        "  --include-private       do not drop RFC1918 and other bogons\n"
        "\n"
        "run:\n"
        "  -o, --out <file>        append JSONL verdicts, enables resume\n"
        "  --resume                skip URLs already in --out\n"
        "  -c, --conc <n>          workers, 1..%d (default %d)\n"
        "  --rate <n>              target starts per second, 0 unlimited\n"
        "  --timeout <s>           per-target deadline (default %d)\n"
        "  --port <n>              port for bare IPs and CIDRs (default 80)\n"
        "  --contact <text>        contact string in User-Agent\n"
        "  --shard k/n             counter shard k of n, 1-based\n"
        "  --seed <n>              permutation seed, must match across shards\n"
        "  --dry-run               count targets and show a sample, no probes\n"
        "  --full                  read to the end instead of stopping at the verdict\n"
        "  --authorized            confirm you may scan the given ranges\n"
        "\n"
        "zones come from https://www.ipdeny.com/ipblocks/data/countries/\n"
        "curl and tar must be installed for --country and --world.\n",
        MAXCONC, DEFCONC, DEFTIMEOUT);
}

/* ---------------------------------- main --------------------------------- */

int scan_main(int argc, char **argv) {
    const char *list = NULL, *countries = NULL, *exclude = NULL;
    const char *shard = NULL;
    int world = 0;

    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(); return 0; }
        if (!strcmp(a, "--world")) { world = 1; continue; }
        if (!strcmp(a, "--resume")) { cfg.resume = 1; continue; }
        if (!strcmp(a, "--refresh-zones")) { cfg.refresh = 1; continue; }
        if (!strcmp(a, "--include-private")) { cfg.private_ok = 1; continue; }
        if (!strcmp(a, "--authorized")) { cfg.authorized = 1; continue; }
        if (!strcmp(a, "--dry-run")) { cfg.dry_run = 1; continue; }
        if (!strcmp(a, "--full")) { cfg.full = 1; continue; }

        if (!strcmp(a, "--mode")) {
            if (++i >= argc) { say("--mode needs a value\n"); return 2; }
            if (!strcmp(argv[i], "servers")) cfg.mode = MODE_SERVERS;
            else if (!strcmp(argv[i], "clients")) cfg.mode = MODE_CLIENTS;
            else if (!strcmp(argv[i], "services")) cfg.mode = MODE_SERVICES;
            else { say("mode: servers, clients or services\n"); return 2; }
            continue;
        }

        const char *v = NULL;
        if (!strcmp(a, "--out") || !strcmp(a, "-o") || !strcmp(a, "--conc") ||
            !strcmp(a, "-c") || !strcmp(a, "--rate") || !strcmp(a, "--timeout") ||
            !strcmp(a, "--country") || !strcmp(a, "--zone-dir") ||
            !strcmp(a, "--contact") || !strcmp(a, "--exclude") ||
            !strcmp(a, "--shard") || !strcmp(a, "--seed") ||
            !strcmp(a, "--port")) {
            if (++i >= argc) { say("%s needs a value\n", a); return 2; }
            v = argv[i];
        } else if (a[0] == '-') {
            say("unknown option %s, try --help\n", a);
            return 2;
        } else if (!list) {
            list = a;
            continue;
        } else {
            say("one target list at a time\n");
            return 2;
        }

        if (!strcmp(a, "--out") || !strcmp(a, "-o")) cfg.out = v;
        else if (!strcmp(a, "--zone-dir")) cfg.zone_dir = v;
        else if (!strcmp(a, "--contact")) cfg.contact = v;
        else if (!strcmp(a, "--country")) countries = v;
        else if (!strcmp(a, "--exclude")) exclude = v;
        else if (!strcmp(a, "--shard")) shard = v;
        else if (!strcmp(a, "--port")) {
            int n = numval(v, 1, 65535, 80);
            if (n < 0) return 2;
            cfg.port = n;
        } else if (!strcmp(a, "--seed")) {
            int n = numval(v, 0, 2147483647, 0);
            if (n < 0) return 2;
            cfg.seed = (uint64_t)(unsigned)n;
        } else {
            int lo = 1, hi = 65535, dflt = 0;
            if (!strcmp(a, "--conc") || !strcmp(a, "-c")) { hi = MAXCONC; dflt = DEFCONC; }
            else if (!strcmp(a, "--timeout")) { hi = 3600; dflt = DEFTIMEOUT; }
            else { lo = 0; hi = 1000000; }
            int n = numval(v, lo, hi, dflt);
            if (n < 0) return 2;
            if (!strcmp(a, "--conc") || !strcmp(a, "-c")) cfg.conc = n;
            else if (!strcmp(a, "--rate")) cfg.rate = n;
            else cfg.timeout = n;
        }
    }

    if (cfg.mode == MODE_CLIENTS) return mode_clients();
    if (cfg.mode == MODE_SERVICES) return mode_services();

    if (!list && !countries && !world) { usage(); return 2; }
    if (list && (countries || world)) {
        say("use either a list or --country/--world\n");
        return 2;
    }
    if ((countries || world) && !cfg.authorized) {
        say("mass scans need --authorized: confirm you may probe these ranges.\n");
        return 2;
    }
    if (cfg.resume && !cfg.out) {
        say("resume needs --out\n");
        return 2;
    }

    if (exclude && load_exclusions(exclude)) { free_all(); return 2; }
    if ((countries || world) && !cfg.private_ok) add_bogons();
    if (nexcl > 1) qsort(excl, nexcl, sizeof *excl, cidr_cmp);
    if (countries || world) {
        if (load_countries(countries, world)) { free_all(); return 2; }
    }
    if (list && load_list(list)) {
        say("some lines in %s were skipped\n", list);
    }
    normalize_sources();
    if (!total) { say("no targets\n"); free_all(); return 2; }

    cfg.cfrom = 0;
    cfg.cto = total;
    if (shard) {
        int k = 0, n = 0;
        if (sscanf(shard, "%d/%d", &k, &n) != 2 || k < 1 || n < 1 || k > n) {
            say("bad shard \"%.40s\", expected k/n\n", shard);
            free_all();
            return 2;
        }
        cfg.cfrom = (uint64_t)(k - 1) * total / (uint64_t)n;
        cfg.cto = (uint64_t)k * total / (uint64_t)n;
    }
    nextidx = cfg.cfrom;
    map_mask = 1;
    map_bits = 0;
    while (map_mask < total) { map_mask <<= 1; map_bits++; }
    map_mask--;

    if (cfg.dry_run) {
        say("dry-run: %llu targets, %llu in this shard, sample:\n",
            (unsigned long long)total, (unsigned long long)(cfg.cto - cfg.cfrom));
        for (uint64_t c = cfg.cfrom; c < cfg.cto && c < cfg.cfrom + 5; c++) {
            struct probe p;
            build(mapidx(c), &p);
            say("  %s\n", p.url);
        }
        free_all();
        return 0;
    }

    if (cfg.resume && cfg.out && rset_load(cfg.out)) { free_all(); return 2; }
    if (cfg.out) {
        cfg.outfd = open(cfg.out, O_WRONLY | O_APPEND | O_CREAT, 0644);
        if (cfg.outfd < 0) { perror(cfg.out); free_all(); return 2; }
    }

    struct rlimit rl;
    if (!getrlimit(RLIMIT_NOFILE, &rl)) {
        if (rl.rlim_cur < (rlim_t)(cfg.conc * 3 + 64) && rl.rlim_max > rl.rlim_cur)
            rl.rlim_cur = rl.rlim_max;
        setrlimit(RLIMIT_NOFILE, &rl);
    }

    sigset_t mask, old;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGCHLD);
    sigprocmask(SIG_BLOCK, &mask, &old);
    signal(SIGPIPE, SIG_IGN);

    int sfd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (sfd < 0 || epfd < 0) { perror("signalfd/epoll"); free_all(); return 2; }
    struct epoll_event ev;
    memset(&ev, 0, sizeof ev);
    ev.events = EPOLLIN;
    ev.data.u64 = EPOLL_SIG;
    epoll_ctl(epfd, EPOLL_CTL_ADD, sfd, &ev);

    wrk = calloc((size_t)cfg.conc, sizeof *wrk);
    if (!wrk) { free_all(); return 2; }
    for (int i = 0; i < cfg.conc; i++) {
        wrk[i].pid = 0;
        wrk[i].sock = -1;
        if (spawn_worker(i, epfd)) {
            say("cannot start worker %d of %d, lowering concurrency\n", i + 1, cfg.conc);
            cfg.conc = i ? i : 1;
            fatal = 1;
            break;
        }
    }
    fatal = 0;

    int64_t t_start = nowms(), t_report = t_start, t_refill = t_start;
    size_t outstanding = 0;
    double budget = 0;

    say("scan %llu targets (%llu in this shard), %d workers, timeout %d s, "
        "rate %s%s, seed %llu\n",
        (unsigned long long)total, (unsigned long long)(cfg.cto - cfg.cfrom),
        cfg.conc, cfg.timeout, cfg.rate ? "limited" : "unlimited",
        cfg.resume ? ", resume" : "", (unsigned long long)cfg.seed);
    if (nloaded) say("resume: %llu lines already in %s\n",
                     (unsigned long long)nloaded, cfg.out);

    while (nextidx < cfg.cto || outstanding) {
        long nap = 100;
        int64_t t = nowms();
        if (cfg.rate) {
            budget += (double)(t - t_refill) * (double)cfg.rate / 1000.0;
            t_refill = t;
            if (budget > TOKENCAP) budget = TOKENCAP;
            long step = 1000 / cfg.rate;
            if (step < 1) step = 1;
            if (nap > step) nap = step;
        }

        while (!stopping && !fatal && outstanding < (size_t)cfg.conc &&
               nextidx < cfg.cto) {
            if (cfg.rate) {
                int64_t u = nowms();
                budget += (double)(u - t_refill) * (double)cfg.rate / 1000.0;
                t_refill = u;
                if (budget > TOKENCAP) budget = TOKENCAP;
                if (budget < 1.0) {
                    double need = (1.0 - budget) * 1000.0 / (double)cfg.rate;
                    nap = need >= 1 ? (long)need : 1;
                    break;
                }
            }
            int w = -1;
            for (int i = 0; i < cfg.conc; i++)
                if (wrk[i].pid > 0 && !wrk[i].busy) { w = i; break; }
            if (w < 0) break;

            uint64_t idx = mapidx(nextidx++);
            struct probe p;
            build(idx, &p);
            if (cfg.resume && rset_has(hashstr(p.url))) {
                done++;
                nskip++;
                continue;
            }
            struct task tsk;
            memset(&tsk, 0, sizeof tsk);
            tsk.idx = idx;
            tsk.p = p;
            if (send(wrk[w].sock, &tsk, sizeof tsk, MSG_NOSIGNAL | MSG_DONTWAIT)
                != (ssize_t)sizeof tsk) {
                nextidx--;
                fatal = 1;
                break;
            }
            wrk[w].busy = 1;
            wrk[w].cur = idx;
            wrk[w].cur_ms = nowms();
            outstanding++;
            if (cfg.rate) budget -= 1.0;
        }

        if (t - t_report >= REPORTMS) {
            t_report = t;
            say("[live %zu] %llu/%llu, %llu vuln, %llu patched, %llu err, eta %s\n",
                outstanding, (unsigned long long)done, (unsigned long long)total,
                (unsigned long long)nvuln, (unsigned long long)npatch,
                (unsigned long long)nerr,
                cfg.rate ? "rate-limited" : "unlimited");
        }

        struct epoll_event events[64];
        int nf = epoll_wait(epfd, events, 64, nap > 100 ? 100 : (int)nap);
        if (nf < 0) {
            if (errno == EINTR) continue;
            fatal = 1;
            break;
        }
        for (int i = 0; i < nf; i++) {
            if (events[i].data.u64 == EPOLL_SIG) {
                struct signalfd_siginfo si[16];
                ssize_t n = read(sfd, si, sizeof si);
                for (ssize_t k = 0; k + (ssize_t)sizeof(struct signalfd_siginfo) <= n;
                     k += (ssize_t)sizeof(struct signalfd_siginfo)) {
                    if (si[k / sizeof(struct signalfd_siginfo)].ssi_signo == SIGINT ||
                        si[k / sizeof(struct signalfd_siginfo)].ssi_signo == SIGTERM)
                        stopping = 1;
                }
                continue;
            }
            size_t slot = (size_t)events[i].data.u64;
            if (slot >= (size_t)cfg.conc || wrk[slot].pid <= 0) continue;
            struct result r;
            ssize_t n = recv(wrk[slot].sock, &r, sizeof r, MSG_DONTWAIT);
            if (n == (ssize_t)sizeof r) {
                if (outstanding) outstanding--;
                print_result(&r, (int)slot);
            } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                int pid = wrk[slot].pid;
                if (wrk[slot].busy && outstanding) {
                    outstanding--;
                    done++;
                    nerr++;
                }
                epoll_ctl(epfd, EPOLL_CTL_DEL, wrk[slot].sock, NULL);
                close(wrk[slot].sock);
                wrk[slot].sock = -1;
                wrk[slot].pid = 0;
                wrk[slot].busy = 0;
                nlive--;
                while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) ;
                if (!stopping && nextidx < cfg.cto && !fatal)
                    spawn_worker((int)slot, epfd);
            }
        }

        if (fatal) break;
    }

    for (int i = 0; i < cfg.conc; i++) {
        if (wrk[i].pid > 0) {
            kill(wrk[i].pid, SIGKILL);
            while (waitpid(wrk[i].pid, NULL, 0) < 0 && errno == EINTR) ;
        }
        if (wrk[i].sock >= 0) close(wrk[i].sock);
    }

    int64_t ms = nowms() - t_start;
    if (nskip) say("resume: %llu targets skipped\n", (unsigned long long)nskip);
    say("%llu targets, %llu vuln, %llu patched, %llu err, %lld ms%s\n",
        (unsigned long long)done, (unsigned long long)nvuln,
        (unsigned long long)npatch, (unsigned long long)nerr, (long long)ms,
        stopping ? " (interrupted)" : "");
    free(wrk);
    close(sfd);
    close(epfd);
    if (cfg.outfd > 0) close(cfg.outfd);
    sigprocmask(SIG_SETMASK, &old, NULL);
    free_all();
    if (fatal) return 1;
    return stopping ? 130 : 0;
}
