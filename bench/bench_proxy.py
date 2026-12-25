#!/usr/bin/env python3
"""
MIT-licensed reproducible throughput & latency benchmark suite for bloodbal.

Compiles a tiny non-blocking C HTTP/1.1 keep-alive upstream server and a
multi-threaded C keep-alive load generator into a temp directory so that
neither the upstream nor the client bottlenecks the native bloodbal proxy.

Benchmarks:
  1. Direct-to-upstream keep-alive baseline (1, 8, 32 concurrent connections)
  2. bloodbal reverse proxy keep-alive (1, 8, 32 concurrent connections) + IdlePool hit%
  3. Perlbal X-Reproxy-File (zero-copy sendfile) vs normal proxy body relay (4 MiB payload)
"""

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

UPSTREAM_C = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_CONNS 256
#define RX_CAP 4096

static volatile int g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

typedef struct {
    int fd;
    char rx[RX_CAP];
    size_t rx_len;
    const char *tx_ptr;
    size_t tx_len;
    size_t tx_off;
} Conn;

typedef struct {
    int pipe_r;
    const char *resp_ok;
    size_t resp_ok_len;
    const char *resp_reproxy;
    size_t resp_reproxy_len;
    const char *resp_direct;
    size_t resp_direct_len;
} UpWorker;

static void set_nb(int fd) {
    int f = fcntl(fd, F_GETFL, 0);
    if (f >= 0) fcntl(fd, F_SETFL, f | O_NONBLOCK);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static void close_conn(Conn *c) {
    if (c->fd >= 0) close(c->fd);
    c->fd = -1;
    c->rx_len = 0;
    c->tx_ptr = NULL;
    c->tx_len = 0;
    c->tx_off = 0;
}

static void *run_up_worker(void *arg) {
    UpWorker *uw = (UpWorker *)arg;
    Conn *conns = calloc(MAX_CONNS, sizeof(Conn));
    if (!conns) return NULL;
    for (int i = 0; i < MAX_CONNS; i++) { conns[i].fd = -1; }
    struct pollfd pfds[MAX_CONNS + 1];

    while (!g_stop) {
        int nfds = 0;
        pfds[nfds].fd = uw->pipe_r;
        pfds[nfds].events = POLLIN;
        nfds++;
        int map[MAX_CONNS + 1];
        map[0] = -1;
        for (int i = 0; i < MAX_CONNS; i++) {
            if (conns[i].fd >= 0) {
                pfds[nfds].fd = conns[i].fd;
                pfds[nfds].events = (conns[i].tx_off < conns[i].tx_len) ? POLLOUT : POLLIN;
                map[nfds] = i;
                nfds++;
            }
        }
        int pr = poll(pfds, (nfds_t)nfds, 50);
        if (pr <= 0) continue;

        if (pfds[0].revents & POLLIN) {
            int fds[64];
            for (;;) {
                ssize_t nr = read(uw->pipe_r, fds, sizeof(fds));
                if (nr <= 0) break;
                int cnt = (int)(nr / (ssize_t)sizeof(int));
                for (int j = 0; j < cnt; j++) {
                    int cfd = fds[j];
                    int placed = 0;
                    for (int i = 0; i < MAX_CONNS; i++) {
                        if (conns[i].fd < 0) {
                            conns[i].fd = cfd;
                            conns[i].rx_len = 0;
                            conns[i].tx_ptr = NULL;
                            conns[i].tx_len = 0;
                            conns[i].tx_off = 0;
                            placed = 1;
                            break;
                        }
                    }
                    if (!placed) close(cfd);
                }
            }
        }

        for (int k = 1; k < nfds; k++) {
            if (!pfds[k].revents) continue;
            Conn *c = &conns[map[k]];
            if (pfds[k].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                close_conn(c);
                continue;
            }
            if (pfds[k].revents & POLLIN) {
                ssize_t n = recv(c->fd, c->rx + c->rx_len, RX_CAP - 1 - c->rx_len, 0);
                if (n <= 0) {
                    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                    close_conn(c);
                    continue;
                }
                c->rx_len += (size_t)n;
                c->rx[c->rx_len] = '\0';
                char *end = strstr(c->rx, "\r\n\r\n");
                if (end) {
                    size_t consumed = (size_t)(end - c->rx) + 4;
                    if (strncmp(c->rx, "GET /reproxy", 12) == 0) {
                        c->tx_ptr = uw->resp_reproxy;
                        c->tx_len = uw->resp_reproxy_len;
                    } else if (strncmp(c->rx, "GET /direct", 11) == 0) {
                        c->tx_ptr = uw->resp_direct;
                        c->tx_len = uw->resp_direct_len;
                    } else {
                        c->tx_ptr = uw->resp_ok;
                        c->tx_len = uw->resp_ok_len;
                    }
                    c->tx_off = 0;
                    if (consumed < c->rx_len) {
                        memmove(c->rx, c->rx + consumed, c->rx_len - consumed);
                        c->rx_len -= consumed;
                    } else {
                        c->rx_len = 0;
                    }
                    while (c->tx_off < c->tx_len) {
                        ssize_t w = send(c->fd, c->tx_ptr + c->tx_off, c->tx_len - c->tx_off, 0);
                        if (w > 0) c->tx_off += (size_t)w;
                        else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                        else { close_conn(c); break; }
                    }
                }
            }
            if (c->fd >= 0 && (pfds[k].revents & POLLOUT)) {
                while (c->tx_off < c->tx_len) {
                    ssize_t w = send(c->fd, c->tx_ptr + c->tx_off, c->tx_len - c->tx_off, 0);
                    if (w > 0) c->tx_off += (size_t)w;
                    else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                    else { close_conn(c); break; }
                }
            }
        }
    }
    for (int i = 0; i < MAX_CONNS; i++) close_conn(&conns[i]);
    free(conns);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    int port = atoi(argv[1]);
    size_t blob_bytes = (size_t)atoll(argv[2]);
    int n_threads = (argc >= 4) ? atoi(argv[3]) : 1;
    if (n_threads < 1) n_threads = 1;
    if (n_threads > 16) n_threads = 16;

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    const char *resp_ok =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 11\r\n"
        "Connection: keep-alive\r\n\r\n"
        "hello world";
    size_t resp_ok_len = strlen(resp_ok);

    const char *resp_reproxy =
        "HTTP/1.1 200 OK\r\n"
        "X-Reproxy-File: /media/blob.bin\r\n"
        "Content-Length: 0\r\n"
        "Connection: keep-alive\r\n\r\n";
    size_t resp_reproxy_len = strlen(resp_reproxy);

    char hdr_buf[256];
    int hlen = snprintf(hdr_buf, sizeof(hdr_buf),
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
        "Content-Length: %zu\r\nConnection: keep-alive\r\n\r\n", blob_bytes);
    size_t resp_direct_len = (size_t)hlen + blob_bytes;
    char *resp_direct = malloc(resp_direct_len);
    memcpy(resp_direct, hdr_buf, (size_t)hlen);
    memset(resp_direct + hlen, 'Z', blob_bytes);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons((uint16_t)port);
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) != 0) { perror("bind"); return 1; }
    if (listen(srv, 1024) != 0) { perror("listen"); return 1; }
    set_nb(srv);

    UpWorker uws[16];
    int pipe_w[16];
    pthread_t tids[16];
    for (int i = 0; i < n_threads; i++) {
        int pfd[2];
        if (pipe(pfd) != 0) return 1;
        fcntl(pfd[0], F_SETFL, O_NONBLOCK);
        pipe_w[i] = pfd[1];
        uws[i].pipe_r = pfd[0];
        uws[i].resp_ok = resp_ok;
        uws[i].resp_ok_len = resp_ok_len;
        uws[i].resp_reproxy = resp_reproxy;
        uws[i].resp_reproxy_len = resp_reproxy_len;
        uws[i].resp_direct = resp_direct;
        uws[i].resp_direct_len = resp_direct_len;
        pthread_create(&tids[i], NULL, run_up_worker, &uws[i]);
    }
    int rr = 0;
    struct pollfd apfd;
    apfd.fd = srv;
    apfd.events = POLLIN;
    while (!g_stop) {
        int pr = poll(&apfd, 1, 50);
        if (pr <= 0) continue;
        for (;;) {
            int cfd = accept(srv, NULL, NULL);
            if (cfd < 0) break;
            set_nb(cfd);
            int target = rr % n_threads;
            rr++;
            if (write(pipe_w[target], &cfd, sizeof(cfd)) != (ssize_t)sizeof(cfd)) close(cfd);
        }
    }
    close(srv);
    for (int i = 0; i < n_threads; i++) close(pipe_w[i]);
    for (int i = 0; i < n_threads; i++) {
        pthread_join(tids[i], NULL);
        close(uws[i].pipe_r);
    }
    free(resp_direct);
    return 0;
}
"""

LOAD_C = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

typedef struct {
    int port;
    const char *path;
    uint64_t end_ns;
    uint64_t ok;
    uint64_t err;
    uint64_t total_bytes;
    uint64_t *lats;
    size_t lat_cap;
    size_t lat_len;
} Worker;

static int dial(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons((uint16_t)port);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void *run_worker(void *arg) {
    Worker *w = (Worker *)arg;
    char req[256];
    int req_len = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\nHost: bench.local\r\nConnection: keep-alive\r\n\r\n",
        w->path);

    size_t buf_cap = 65536;
    char *buf = malloc(buf_cap);
    size_t buf_len = 0;

    int fd = dial(w->port);
    if (fd < 0) { w->err++; free(buf); return NULL; }

    while (now_ns() < w->end_ns) {
        uint64_t t0 = now_ns();
        ssize_t s = send(fd, req, (size_t)req_len, 0);
        if (s != req_len) {
            w->err++;
            close(fd);
            fd = dial(w->port);
            buf_len = 0;
            if (fd < 0) break;
            continue;
        }

        // Read response head
        char *hend = NULL;
        while (!hend) {
            if (buf_len >= buf_cap - 1) { w->err++; goto reconnect; }
            ssize_t n = recv(fd, buf + buf_len, buf_cap - 1 - buf_len, 0);
            if (n <= 0) { w->err++; goto reconnect; }
            buf_len += (size_t)n;
            buf[buf_len] = '\0';
            hend = strstr(buf, "\r\n\r\n");
        }

        size_t head_len = (size_t)(hend - buf) + 4;
        if (strncmp(buf, "HTTP/1.1 200", 12) != 0) {
            w->err++;
            goto reconnect;
        }
        size_t cl = 0;
        char *clp = strstr(buf, "Content-Length:");
        if (!clp) clp = strstr(buf, "content-length:");
        if (clp && clp < hend) cl = (size_t)strtoull(clp + 15, NULL, 10);

        size_t have_body = buf_len - head_len;
        size_t body_read = have_body;
        if (have_body >= cl) {
            size_t leftover = have_body - cl;
            if (leftover > 0) memmove(buf, buf + head_len + cl, leftover);
            buf_len = leftover;
        } else {
            buf_len = 0;
            while (body_read < cl) {
                size_t want = cl - body_read;
                if (want > buf_cap) want = buf_cap;
                ssize_t n = recv(fd, buf, want, 0);
                if (n <= 0) { w->err++; goto reconnect; }
                body_read += (size_t)n;
            }
        }

        uint64_t dt_us = (now_ns() - t0) / 1000ULL;
        w->ok++;
        w->total_bytes += cl;
        if (w->lat_len < w->lat_cap) w->lats[w->lat_len++] = dt_us;
        continue;

    reconnect:
        close(fd);
        fd = dial(w->port);
        buf_len = 0;
        if (fd < 0) break;
    }

    if (fd >= 0) close(fd);
    free(buf);
    return NULL;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    if (argc < 5) return 2;
    int port = atoi(argv[1]);
    const char *path = argv[2];
    int threads = atoi(argv[3]);
    double secs = atof(argv[4]);

    Worker *ws = calloc((size_t)threads, sizeof(Worker));
    pthread_t *tids = calloc((size_t)threads, sizeof(pthread_t));
    uint64_t start = now_ns();
    uint64_t end = start + (uint64_t)(secs * 1e9);

    for (int i = 0; i < threads; i++) {
        ws[i].port = port;
        ws[i].path = path;
        ws[i].end_ns = end;
        ws[i].lat_cap = 200000;
        ws[i].lats = malloc(ws[i].lat_cap * sizeof(uint64_t));
        pthread_create(&tids[i], NULL, run_worker, &ws[i]);
    }
    uint64_t total_ok = 0, total_err = 0, total_bytes = 0;
    size_t total_lats = 0;
    for (int i = 0; i < threads; i++) {
        pthread_join(tids[i], NULL);
        total_ok += ws[i].ok;
        total_err += ws[i].err;
        total_bytes += ws[i].total_bytes;
        total_lats += ws[i].lat_len;
    }
    double elapsed = (double)(now_ns() - start) / 1e9;

    uint64_t *all = malloc((total_lats ? total_lats : 1) * sizeof(uint64_t));
    size_t off = 0;
    for (int i = 0; i < threads; i++) {
        memcpy(all + off, ws[i].lats, ws[i].lat_len * sizeof(uint64_t));
        off += ws[i].lat_len;
        free(ws[i].lats);
    }
    qsort(all, total_lats, sizeof(uint64_t), cmp_u64);
    uint64_t p50 = total_lats ? all[(size_t)(total_lats * 0.50)] : 0;
    uint64_t p95 = total_lats ? all[(size_t)(total_lats * 0.95)] : 0;
    uint64_t p99 = total_lats ? all[(size_t)(total_lats * 0.99)] : 0;

    printf("{\"ok\":%llu,\"err\":%llu,\"elapsed\":%.4f,\"rps\":%.1f,\"mb_s\":%.1f,\"p50_us\":%llu,\"p95_us\":%llu,\"p99_us\":%llu}\n",
        (unsigned long long)total_ok,
        (unsigned long long)total_err,
        elapsed,
        (double)total_ok / elapsed,
        ((double)total_bytes / (1024.0 * 1024.0)) / elapsed,
        (unsigned long long)p50,
        (unsigned long long)p95,
        (unsigned long long)p99);

    free(all);
    free(ws);
    free(tids);
    return 0;
}
"""


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_ready(port, path="/ok"):
    for _ in range(100):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=0.5) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.03)
    raise RuntimeError(f"port {port} did not become ready")


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./target/bloodbal"
    secs = float(sys.argv[2]) if len(sys.argv) > 2 else 2.5
    blob_bytes = 4 * 1024 * 1024  # 4 MiB

    with tempfile.TemporaryDirectory(prefix="bloodbal_bench_") as td:
        up_c = os.path.join(td, "upstream.c")
        up_bin = os.path.join(td, "upstream")
        ld_c = os.path.join(td, "load.c")
        ld_bin = os.path.join(td, "load")
        with open(up_c, "w") as f:
            f.write(UPSTREAM_C)
        with open(ld_c, "w") as f:
            f.write(LOAD_C)
        subprocess.run(["cc", "-O2", "-pthread", "-o", up_bin, up_c], check=True)
        subprocess.run(["cc", "-O2", "-pthread", "-o", ld_bin, ld_c], check=True)

        media_dir = os.path.join(td, "media")
        os.makedirs(media_dir, exist_ok=True)
        blob_path = os.path.join(media_dir, "blob.bin")
        with open(blob_path, "wb") as f:
            f.write(b"Z" * blob_bytes)

        up_port, proxy_port, admin_port = free_port(), free_port(), free_port()
        cfg_path = os.path.join(td, "bench.toml")
        with open(cfg_path, "w") as f:
            f.write(f"""listen = "127.0.0.1:{proxy_port}"
admin = "127.0.0.1:{admin_port}"

[[pools]]
name = "app"
balance = "round_robin"
max_idle_per_backend = 64
allow_reproxy = true
backends = ["127.0.0.1:{up_port}"]

[[routes]]
path_prefix = "/"
pool = "app"

[reproxy]
max_hops = 2

[[reproxy.mounts]]
prefix = "/media"
root_dir = "{media_dir}"
""")

        up_proc = subprocess.Popen([up_bin, str(up_port), str(blob_bytes), "4"])
        bb_proc = subprocess.Popen([binary, "-c", cfg_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        mw_port = free_port()
        mw_cfg_path = os.path.join(td, "bench_mw.toml")
        with open(mw_cfg_path, "w") as f:
            f.write(f"""listen = "127.0.0.1:{mw_port}"

[[pools]]
name = "app"
balance = "round_robin"
max_idle_per_backend = 64
backends = ["127.0.0.1:{up_port}"]

[[routes]]
path_prefix = "/"
pool = "app"
""")
        bb_mw_proc = subprocess.Popen([binary, "-c", mw_cfg_path, "--workers", "4"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        try:
            wait_ready(up_port, "/ok")
            wait_ready(proxy_port, "/ok")
            wait_ready(mw_port, "/ok")

            def run_load(port, path, concurrency, dur=secs):
                # Short warmup
                subprocess.run([ld_bin, str(port), path, str(concurrency), "0.3"], check=True, capture_output=True)
                out = subprocess.check_output([ld_bin, str(port), path, str(concurrency), str(dur)], text=True)
                return json.loads(out)

            print(f"=== bloodbal HTTP/1.1 Keep-Alive Benchmark ({secs:.1f}s per run, loopback) ===")
            print(f"{'Scenario':<34} {'Conc':>4} {'Req/s':>10} {'P50 us':>8} {'P95 us':>8} {'P99 us':>8} {'Err':>5}")
            print("-" * 83)

            for c in (1, 8, 32):
                d = run_load(up_port, "/ok", c)
                print(f"{'Direct 4T C upstream (/ok)':<34} {c:>4} {d['rps']:>10.1f} {d['p50_us']:>8} {d['p95_us']:>8} {d['p99_us']:>8} {d['err']:>5}")
                p = run_load(proxy_port, "/ok", c)
                print(f"{'bloodbal 1-worker (/ok)':<34} {c:>4} {p['rps']:>10.1f} {p['p50_us']:>8} {p['p95_us']:>8} {p['p99_us']:>8} {p['err']:>5}")

            print()
            print(f"=== Multi-Worker Round-Robin Scaling (--workers 4 vs 4T C upstream) ===")
            print(f"{'Scenario':<34} {'Conc':>4} {'Req/s':>10} {'P50 us':>8} {'P95 us':>8} {'P99 us':>8} {'Err':>5}")
            print("-" * 83)
            for c in (32, 64):
                d = run_load(up_port, "/ok", c)
                print(f"{'Direct 4T C upstream (/ok)':<34} {c:>4} {d['rps']:>10.1f} {d['p50_us']:>8} {d['p95_us']:>8} {d['p99_us']:>8} {d['err']:>5}")
                mw = run_load(mw_port, "/ok", c)
                print(f"{'bloodbal 4-worker (/ok)':<34} {c:>4} {mw['rps']:>10.1f} {mw['p50_us']:>8} {mw['p95_us']:>8} {mw['p99_us']:>8} {mw['err']:>5}")

            print()
            print(f"=== Large File Delivery: Normal Proxy Relay vs Perlbal X-Reproxy-File (4 MiB, 4 clients) ===")
            print(f"{'Scenario':<34} {'Conc':>4} {'Req/s':>10} {'MB/s':>9} {'P50 us':>8} {'P99 us':>8} {'Err':>5}")
            print("-" * 84)
            relay = run_load(proxy_port, "/direct", 4, secs)
            print(f"{'bloodbal normal relay (4 MiB)':<34} {4:>4} {relay['rps']:>10.1f} {relay['mb_s']:>9.1f} {relay['p50_us']:>8} {relay['p99_us']:>8} {relay['err']:>5}")
            reproxy = run_load(proxy_port, "/reproxy", 4, secs)
            print(f"{'bloodbal X-Reproxy-File sendfile':<34} {4:>4} {reproxy['rps']:>10.1f} {reproxy['mb_s']:>9.1f} {reproxy['p50_us']:>8} {reproxy['p99_us']:>8} {reproxy['err']:>5}")

            status = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{admin_port}/status").read().decode())
            hits = status["pool_hits"]
            misses = status["pool_misses"]
            hit_pct = (100.0 * hits / (hits + misses)) if (hits + misses) else 0.0
            print()
            print(
                f"Admin /status summary: completed={status['requests_completed']} failed={status['requests_failed']} "
                f"reproxy_files={status['reproxy_files_served']} pool_hits={hits} pool_misses={misses} "
                f"(IdlePool reuse={hit_pct:.2f}%)"
            )
        finally:
            bb_mw_proc.send_signal(signal.SIGTERM)
            bb_proc.send_signal(signal.SIGTERM)
            up_proc.send_signal(signal.SIGTERM)
            for proc in (bb_mw_proc, bb_proc, up_proc):
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()


if __name__ == "__main__":
    main()
