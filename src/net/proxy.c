/* SPDX-License-Identifier: Apache-2.0 */
#include "proxy.h"
#include "src/leash.h"
#include "src/sandbox/sandbox.h"
#include "src/supervise.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define REQUEST_TIMEOUT_MS 15000
#define CONNECT_TIMEOUT_MS 20000
#define MAX_CONNECTIONS 128
#define EXIT_REFUSED_BY_POLICY 3

/* ---- Requests ---- */

static bool is_host_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
}

/* "host:port" as st_hosts_parse accepts it: a name, never an address. */
static bool parse_target(const char *s, size_t n, st_connect_request *out) {
    const char *colon = memchr(s, ':', n);
    if (!colon || colon == s)
        return false;
    size_t host_len = (size_t)(colon - s), digits = n - host_len - 1;
    if (host_len > 1 && s[host_len - 1] == '.')
        host_len--; /* "example.com." is the same host */
    if (host_len >= sizeof out->host || digits < 1 || digits > 5 || colon[1] == '0')
        return false;
    for (size_t i = 0; i < host_len; i++) {
        char c = s[i];
        if (c >= 'A' && c <= 'Z')
            c = (char)(c - 'A' + 'a');
        if (!is_host_char(c))
            return false;
        out->host[i] = c;
    }
    out->host[host_len] = '\0';
    out->port = 0;
    for (size_t i = 0; i < digits; i++) {
        if (colon[1 + i] < '0' || colon[1 + i] > '9')
            return false;
        out->port = out->port * 10 + (colon[1 + i] - '0');
    }
    return out->port <= 65535 && out->host[0] != '.' && out->host[0] != '-';
}

st_req_result st_proxy_parse(const char *data, size_t n, st_connect_request *out) {
    static const char end[] = "\r\n\r\n";
    const char *stop = NULL;
    for (size_t i = 0; i + 4 <= n && !stop; i++)
        if (memcmp(data + i, end, 4) == 0)
            stop = data + i;
    if (!stop)
        return n >= ST_PROXY_MAX_REQUEST ? ST_REQ_BAD : ST_REQ_INCOMPLETE;
    out->used = (size_t)(stop - data) + 4;
    if (out->used > ST_PROXY_MAX_REQUEST)
        return ST_REQ_BAD;
    const char *line_end = memchr(data, '\r', out->used);
    size_t len = (size_t)(line_end - data);
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)data[i] < 0x20 || (unsigned char)data[i] > 0x7e)
            return ST_REQ_BAD;
    /* <method> SP <target> SP HTTP/1.<digit> */
    const char *sp1 = memchr(data, ' ', len);
    const char *sp2 = sp1 ? memchr(sp1 + 1, ' ', len - (size_t)(sp1 + 1 - data)) : NULL;
    if (!sp1 || !sp2 || sp1 == data || sp2 == sp1 + 1 || (size_t)(data + len - sp2) != 9 ||
        memcmp(sp2, " HTTP/1.", 8) != 0 || sp2[8] < '0' || sp2[8] > '9')
        return ST_REQ_BAD;
    if (sp1 - data != 7 || memcmp(data, "CONNECT", 7) != 0)
        return ST_REQ_NOT_CONNECT;
    return parse_target(sp1 + 1, (size_t)(sp2 - sp1 - 1), out) ? ST_REQ_OK : ST_REQ_BAD;
}

bool st_proxy_allowed(const st_strv *allow, const char *host, int port) {
    if (port == 443)
        return st_strv_has(allow, host);
    char *entry = st_asprintf("%s:%d", host, port);
    bool ok = st_strv_has(allow, entry);
    free(entry);
    return ok;
}

/* ---- Addresses ---- */

static bool public_v4(uint32_t a) {
    static const struct {
        uint32_t net;
        int bits;
    } closed[] = {{0x00000000, 8},  /* this network */
                  {0x0a000000, 8},  /* private */
                  {0x64400000, 10}, /* shared by carriers */
                  {0x7f000000, 8},  /* loopback */
                  {0xa9fe0000, 16}, /* link-local, including metadata services */
                  {0xac100000, 12}, /* private */
                  {0xc0000000, 24}, /* protocol assignments */
                  {0xc0000200, 24}, /* documentation */
                  {0xc0586300, 24}, /* 6to4 relays */
                  {0xc0a80000, 16}, /* private */
                  {0xc6120000, 15}, /* benchmarking */
                  {0xc6336400, 24}, /* documentation */
                  {0xcb007100, 24}, /* documentation */
                  {0xe0000000, 3}}; /* multicast and reserved */
    for (size_t i = 0; i < sizeof closed / sizeof *closed; i++)
        if ((a >> (32 - closed[i].bits)) == (closed[i].net >> (32 - closed[i].bits)))
            return false;
    return true;
}

bool st_proxy_public_address(const struct sockaddr *a) {
    if (a->sa_family == AF_INET) {
        struct sockaddr_in in;
        memcpy(&in, a, sizeof in);
        return public_v4(ntohl(in.sin_addr.s_addr));
    }
    if (a->sa_family != AF_INET6)
        return false;
    struct sockaddr_in6 in6;
    memcpy(&in6, a, sizeof in6);
    const uint8_t *b = in6.sin6_addr.s6_addr;
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    static const uint8_t nat64[12] = {0, 0x64, 0xff, 0x9b};
    /* Addresses that only wrap an IPv4 address are judged by that address. */
    if (memcmp(b, mapped, 12) == 0 || memcmp(b, nat64, 12) == 0)
        return public_v4((uint32_t)b[12] << 24 | (uint32_t)b[13] << 16 | (uint32_t)b[14] << 8 |
                         b[15]);
    /* Only 2000::/3 is public, and parts of it are not. */
    if ((b[0] & 0xe0) != 0x20)
        return false;
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8)
        return false; /* documentation */
    if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00)
        return false; /* Teredo, which wraps other addresses */
    if (b[0] == 0x20 && b[1] == 0x02)
        return false; /* 6to4, likewise */
    return true;
}

/* ---- One connection ---- */

static bool send_all(int fd, const char *data, size_t n) {
    while (n > 0) {
        ssize_t w = send(fd, data, n,
#ifdef MSG_NOSIGNAL
                         MSG_NOSIGNAL
#else
                         0
#endif
        );
        if (w < 0 && errno == EINTR)
            continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd p = {.fd = fd, .events = POLLOUT};
            poll(&p, 1, 1000);
            continue;
        }
        if (w <= 0)
            return false;
        data += w;
        n -= (size_t)w;
    }
    return true;
}

static void reply(int fd, const char *status, const char *why) {
    char text[512];
    int n = snprintf(text, sizeof text,
                     "HTTP/1.1 %s\r\nContent-Type: text/plain\r\nConnection: close\r\n"
                     "Content-Length: %zu\r\n\r\nstanch: %s\n",
                     status, strlen(why) + 9, why);
    if (n > 0)
        send_all(fd, text, (size_t)n < sizeof text ? (size_t)n : sizeof text - 1);
}

void st_proxy_relay(int a, int b) {
    static char buf[2][65536];
    const int fd[2] = {a, b};
    bool open_[2] = {true, true}; /* whether fd[i] may still send data */
    while (open_[0] || open_[1]) {
        struct pollfd p[2] = {{.fd = open_[0] ? a : -1, .events = POLLIN},
                              {.fd = open_[1] ? b : -1, .events = POLLIN}};
        if (poll(p, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        for (int i = 0; i < 2; i++) {
            if (!p[i].revents)
                continue;
            ssize_t r = recv(fd[i], buf[i], sizeof buf[i], 0);
            if (r < 0 && (errno == EINTR || errno == EAGAIN))
                continue;
            if (r > 0 && send_all(fd[1 - i], buf[i], (size_t)r))
                continue;
            if (r != 0)
                return; /* broken: nothing more can be delivered */
            open_[i] = false;
            shutdown(fd[1 - i], SHUT_WR); /* pass the end of the data on */
        }
    }
}

static int connect_within(const struct addrinfo *ai, int timeout_ms) {
    int fd = socket(ai->ai_family, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    int r = connect(fd, ai->ai_addr, ai->ai_addrlen), e = 0;
    if (r != 0 && errno == EINPROGRESS) {
        struct pollfd p = {.fd = fd, .events = POLLOUT};
        socklen_t len = sizeof e;
        r = poll(&p, 1, timeout_ms) == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &len) == 0 &&
                    e == 0
                ? 0
                : -1;
    }
    if (r != 0) {
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFL, 0);
    return fd;
}

/* Returns a connection to a public address of the host. -1: none could be made.
 * -2: the name leads only to addresses that are not public; `refused` names one. */
static int connect_public(const char *host, int port, char refused[64]) {
    char service[8];
    snprintf(service, sizeof service, "%d", port);
    const struct addrinfo hints = {.ai_socktype = SOCK_STREAM};
    struct addrinfo *list = NULL;
    if (getaddrinfo(host, service, &hints, &list) != 0)
        return -1;
    int fd = -1;
    bool any_public = false;
    /* The address that was checked is the address that is used: asking again
     * could give a different answer. */
    for (const struct addrinfo *ai = list; ai && fd < 0; ai = ai->ai_next) {
        if (!st_proxy_public_address(ai->ai_addr)) {
            getnameinfo(ai->ai_addr, ai->ai_addrlen, refused, 64, NULL, 0, NI_NUMERICHOST);
            continue;
        }
        any_public = true;
        fd = connect_within(ai, CONNECT_TIMEOUT_MS);
    }
    const bool only_private = list && !any_public;
    freeaddrinfo(list);
    return fd >= 0 ? fd : only_private ? -2 : -1;
}

static int handle(int client, const st_strv *allow) {
    char request[ST_PROXY_MAX_REQUEST];
    size_t have = 0;
    st_connect_request q;
    st_req_result r = ST_REQ_INCOMPLETE;
    const int64_t deadline = st_now_ms() + REQUEST_TIMEOUT_MS;
    while (r == ST_REQ_INCOMPLETE) {
        struct pollfd p = {.fd = client, .events = POLLIN};
        int64_t left = deadline - st_now_ms();
        if (left <= 0 || poll(&p, 1, (int)left) <= 0)
            return 1;
        ssize_t got = recv(client, request + have, sizeof request - have, 0);
        if (got <= 0)
            return 1;
        have += (size_t)got;
        r = st_proxy_parse(request, have, &q);
    }
    if (r == ST_REQ_BAD) {
        reply(client, "400 Bad Request", "this proxy accepts only CONNECT host:port");
        return 1;
    }
    if (r == ST_REQ_NOT_CONNECT) {
        fprintf(stderr, "stanch: blocked a plain HTTP request: only HTTPS is carried\n");
        reply(client, "405 Method Not Allowed", "only HTTPS (CONNECT) is carried");
        return EXIT_REFUSED_BY_POLICY;
    }
    if (!st_proxy_allowed(allow, q.host, q.port)) {
        fprintf(stderr, "stanch: blocked a connection to %s:%d, which is not in the allowlist\n",
                q.host, q.port);
        reply(client, "403 Forbidden", "this host is not in the allowlist (--net-allow)");
        return EXIT_REFUSED_BY_POLICY;
    }
    char address[64] = "";
    int upstream = connect_public(q.host, q.port, address);
    if (upstream == -2) {
        fprintf(stderr,
                "stanch: blocked a connection to %s:%d, which leads to %s and not to a public "
                "address\n",
                q.host, q.port, address);
        reply(client, "403 Forbidden", "this host does not have a public address");
        return EXIT_REFUSED_BY_POLICY;
    }
    if (upstream < 0) {
        reply(client, "502 Bad Gateway", "the host could not be reached");
        return 1;
    }
    static const char established[] = "HTTP/1.1 200 Connection established\r\n\r\n";
    if (send_all(client, established, sizeof established - 1) &&
        (have == q.used || send_all(upstream, request + q.used, have - q.used)))
        st_proxy_relay(client, upstream);
    close(upstream);
    return 0;
}

/* ---- The proxy process ---- */

static volatile sig_atomic_t stopping;

static void on_stop(int sig) {
    (void)sig;
    stopping = 1;
}

static int descriptor(const char *text) {
    char *end;
    long n = strtol(text, &end, 10);
    return *end || n < 0 || n > 65535 ? -1 : (int)n;
}

/* Collects finished connections. Returns how many are still open. */
static int reap(int running, int64_t *refused) {
    int ws;
    while (running > 0 && waitpid(-1, &ws, WNOHANG) > 0) {
        running--;
        *refused += WIFEXITED(ws) && WEXITSTATUS(ws) == EXIT_REFUSED_BY_POLICY;
    }
    return running;
}

int st_proxy_main(int argc, char **argv) {
    const int listener = argc >= 2 ? descriptor(argv[0]) : -1;
    const int report = argc >= 2 ? descriptor(argv[1]) : -1;
    st_err err = {{0}};
    if (listener < 0 || report < 0 || !st_sandbox_confine_proxy(&err)) {
        fprintf(stderr, "stanch: the proxy cannot start: %s\n",
                err.msg[0] ? err.msg : "bad arguments");
        return ST_EXIT_REFUSED;
    }
    st_strv allow = {0};
    for (int i = 2; i < argc; i++)
        st_strv_add(&allow, argv[i]);
    struct sigaction sa = {.sa_handler = on_stop};
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    fcntl(listener, F_SETFL, O_NONBLOCK);

    int running = 0;
    int64_t refused = 0;
    while (!stopping) {
        /* If Stanch is gone, so is the reader of the report. */
        struct pollfd p[2] = {{.fd = running < MAX_CONNECTIONS ? listener : -1, .events = POLLIN},
                              {.fd = report, .events = 0}};
        int n = poll(p, 2, 200);
        running = reap(running, &refused);
        if (n <= 0)
            continue;
        if (p[1].revents)
            break;
        int client = accept(listener, NULL, NULL);
        if (client < 0)
            continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(listener);
            close(report);
            signal(SIGTERM, SIG_DFL);
            fcntl(client, F_SETFL, 0);
            _exit(handle(client, &allow));
        }
        running += pid > 0;
        close(client);
    }
    close(listener);
    signal(SIGTERM, SIG_IGN);
    kill(0, SIGTERM); /* the connections that are still open */
    int ws;
    while (running > 0 && (waitpid(-1, &ws, 0) > 0 || errno == EINTR)) {
        if (errno == EINTR)
            continue;
        running--;
        refused += WIFEXITED(ws) && WEXITSTATUS(ws) == EXIT_REFUSED_BY_POLICY;
    }
    char text[24];
    int len = snprintf(text, sizeof text, "%lld\n", (long long)refused);
    (void)!write(report, text, (size_t)len);
    st_strv_free(&allow);
    return 0;
}

/* ---- Used by Stanch itself ---- */

int st_proxy_listen(int *port) {
    struct sockaddr_in a = {.sin_family = AF_INET};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof a;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0 &&
        (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0 || bind(fd, (struct sockaddr *)&a, sizeof a) != 0 ||
         listen(fd, 128) != 0 || getsockname(fd, (struct sockaddr *)&a, &len) != 0)) {
        close(fd);
        fd = -1;
    }
    if (fd >= 0)
        *port = ntohs(a.sin_port);
    return fd;
}

void st_proxy_env(st_strv *env, int port) {
    static const char *const names[] = {"HTTPS_PROXY", "https_proxy", "HTTP_PROXY",
                                        "http_proxy",  "ALL_PROXY",   "all_proxy",
                                        "NO_PROXY",    "no_proxy",    "NODE_USE_ENV_PROXY"};
    st_strv kept = {0};
    for (size_t i = 0; i < env->n; i++) {
        bool ours = false;
        for (size_t k = 0; k < sizeof names / sizeof *names && !ours; k++) {
            size_t n = strlen(names[k]);
            ours = strncmp(env->v[i], names[k], n) == 0 && env->v[i][n] == '=';
        }
        if (!ours)
            st_strv_add(&kept, env->v[i]);
    }
    st_strv_free(env);
    *env = kept;
    for (size_t k = 0; k < 6; k++)
        st_strv_take(env, st_asprintf("%s=http://127.0.0.1:%d", names[k], port));
    st_strv_add(env, "NO_PROXY=");
    st_strv_add(env, "no_proxy=");
    st_strv_add(env, "NODE_USE_ENV_PROXY=1"); /* Node ignores the settings without it */
}

bool st_proxy_start(st_proxy *p, const char *self, const st_strv *prefix, int listener,
                    const st_strv *allow, st_err *err) {
    int report[2];
    *p = (st_proxy){.pid = -1, .report = -1};
    if (pipe(report) != 0) {
        st_err_set(err, "cannot create a pipe: %s", strerror(errno));
        close(listener);
        return false;
    }
    fcntl(report[0], F_SETFD, FD_CLOEXEC);
    char fds[2][16];
    snprintf(fds[0], sizeof fds[0], "%d", listener);
    snprintf(fds[1], sizeof fds[1], "%d", report[1]);
    st_strv argv = {0};
    for (size_t i = 0; prefix && i < prefix->n; i++)
        st_strv_add(&argv, prefix->v[i]);
    st_strv_add(&argv, prefix ? self : "stanch");
    st_strv_add(&argv, "__proxy");
    st_strv_add(&argv, fds[0]);
    st_strv_add(&argv, fds[1]);
    for (size_t i = 0; i < allow->n; i++)
        st_strv_add(&argv, allow->v[i]);
    p->pid = fork();
    if (p->pid == 0) {
        st_supervise_child(); /* a group of its own, so that it can end its connections */
        fcntl(listener, F_SETFD, 0);
        fcntl(report[1], F_SETFD, 0);
        /* No environment: it could change how names are looked up. */
        char *const none[] = {NULL};
        execve(prefix ? prefix->v[0] : self, argv.v, none);
        _exit(ST_EXIT_REFUSED);
    }
    st_strv_free(&argv);
    close(listener);
    close(report[1]);
    if (p->pid < 0) {
        st_err_set(err, "cannot start a process: %s", strerror(errno));
        close(report[0]);
        return false;
    }
    st_leash_track(p->pid, false);
    p->report = report[0];
    return true;
}

int64_t st_proxy_stop(st_proxy *p) {
    if (p->pid <= 0)
        return -1;
    kill(p->pid, SIGTERM);
    char text[24] = "";
    size_t have = 0;
    ssize_t r;
    while (have < sizeof text - 1 &&
           ((r = read(p->report, text + have, sizeof text - 1 - have)) > 0 ||
            (r < 0 && errno == EINTR)))
        if (r > 0)
            have += (size_t)r;
    close(p->report);
    int ws;
    while (waitpid(p->pid, &ws, 0) < 0 && errno == EINTR)
        ;
    st_leash_untrack(p->pid);
    *p = (st_proxy){.pid = -1, .report = -1};
    char *end;
    long long n = strtoll(text, &end, 10);
    return have > 1 && *end == '\n' && n >= 0 ? n : -1;
}
