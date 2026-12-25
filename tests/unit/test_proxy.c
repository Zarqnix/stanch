/* SPDX-License-Identifier: Apache-2.0 */
#include "src/net/proxy.h"
#include "stanch/policy.h"
#include "test.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static st_req_result parse(const char *text, st_connect_request *q) {
    return st_proxy_parse(text, strlen(text), q);
}

static void test_requests(void) {
    st_connect_request q;
    static const char good[] = "CONNECT Example.COM.:8443 HTTP/1.1\r\nHost: x\r\n\r\nrest";
    CHECK(parse(good, &q) == ST_REQ_OK);
    CHECK_STR(q.host, "example.com");
    CHECK(q.port == 8443 && q.used == strlen(good) - 4);
    CHECK(parse("CONNECT a.b:443 HTTP/1.0\r\n\r\n", &q) == ST_REQ_OK && q.port == 443);
    for (size_t n = 0; n < strlen(good) - 4; n++) /* any part of it is not enough */
        CHECK(st_proxy_parse(good, n, &q) == ST_REQ_INCOMPLETE);
    CHECK(parse("GET http://a.b/ HTTP/1.1\r\n\r\n", &q) == ST_REQ_NOT_CONNECT);
    CHECK(parse("connect a.b:443 HTTP/1.1\r\n\r\n", &q) == ST_REQ_NOT_CONNECT);
    static const char *const bad[] = {
        "CONNECT a.b HTTP/1.1\r\n\r\n",   /* no port */
        "CONNECT a.b:0 HTTP/1.1\r\n\r\n", /* no such port */
        "CONNECT a.b:65536 HTTP/1.1\r\n\r\n",
        "CONNECT a.b:443x HTTP/1.1\r\n\r\n",
        "CONNECT a.b:0443 HTTP/1.1\r\n\r\n",
        "CONNECT :443 HTTP/1.1\r\n\r\n",
        "CONNECT [::1]:443 HTTP/1.1\r\n\r\n", /* an address, not a name */
        "CONNECT a_b:443 HTTP/1.1\r\n\r\n",
        "CONNECT a.b:443@evil:443 HTTP/1.1\r\n\r\n",
        "CONNECT a.b:443  HTTP/1.1\r\n\r\n", /* two spaces */
        "CONNECT a.b:443 HTTP/2.0\r\n\r\n",
        "CONNECT a.b:443 HTTP/1.1 x\r\n\r\n",
        "CONNECT a.b:443\r\n\r\n",
        "CONNECT a\tb:443 HTTP/1.1\r\n\r\n",
        "CONNECT caf\xc3\xa9.fr:443 HTTP/1.1\r\n\r\n",
        " CONNECT a.b:443 HTTP/1.1\r\n\r\n",
        "\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(parse(bad[i], &q) == ST_REQ_BAD);
    /* A NUL in the first line, and a request that never ends. */
    CHECK(st_proxy_parse("CONNECT a\0b:443 HTTP/1.1\r\n\r\n", 30, &q) == ST_REQ_BAD);
    char *endless = st_malloc(ST_PROXY_MAX_REQUEST + 8);
    memset(endless, 'a', ST_PROXY_MAX_REQUEST + 8);
    CHECK(st_proxy_parse(endless, ST_PROXY_MAX_REQUEST - 1, &q) == ST_REQ_INCOMPLETE);
    CHECK(st_proxy_parse(endless, ST_PROXY_MAX_REQUEST, &q) == ST_REQ_BAD);
    memcpy(endless + ST_PROXY_MAX_REQUEST, "\r\n\r\n", 4);
    CHECK(st_proxy_parse(endless, ST_PROXY_MAX_REQUEST + 4, &q) == ST_REQ_BAD);
    free(endless);
    char long_host[300] = "CONNECT ";
    memset(long_host + 8, 'a', 254);
    strcpy(long_host + 8 + 254, ":443 HTTP/1.1\r\n\r\n");
    CHECK(parse(long_host, &q) == ST_REQ_BAD);
}

static void test_allowed(void) {
    st_strv allow = {0};
    st_err err;
    CHECK(st_hosts_parse("api.example.com,Git.Example.com:22,x.test:443", &allow, &err));
    CHECK(st_proxy_allowed(&allow, "api.example.com", 443));
    CHECK(st_proxy_allowed(&allow, "git.example.com", 22));
    CHECK(st_proxy_allowed(&allow, "x.test", 443));
    CHECK(!st_proxy_allowed(&allow, "api.example.com", 80)); /* another port */
    CHECK(!st_proxy_allowed(&allow, "git.example.com", 443));
    CHECK(!st_proxy_allowed(&allow, "example.com", 443)); /* no wildcards */
    CHECK(!st_proxy_allowed(&allow, "evil.api.example.com", 443));
    CHECK(!st_proxy_allowed(&allow, "api.example.com.evil.test", 443));
    CHECK(!st_proxy_allowed(&allow, "", 443));
    st_strv_free(&allow);
}

static bool is_public(const char *text) {
    struct sockaddr_in a4 = {.sin_family = AF_INET};
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6};
    if (inet_pton(AF_INET, text, &a4.sin_addr) == 1)
        return st_proxy_public_address((struct sockaddr *)&a4);
    CHECK(inet_pton(AF_INET6, text, &a6.sin6_addr) == 1);
    return st_proxy_public_address((struct sockaddr *)&a6);
}

static void test_addresses(void) {
    static const char *const closed[] = {"127.0.0.1",
                                         "127.255.255.254",
                                         "10.0.0.1",
                                         "172.16.0.1",
                                         "172.31.255.255",
                                         "192.168.1.1",
                                         "169.254.169.254",
                                         "100.64.0.1",
                                         "0.0.0.0",
                                         "224.0.0.1",
                                         "255.255.255.255",
                                         "198.18.0.1",
                                         "192.0.2.1",
                                         "240.0.0.1",
                                         "::1",
                                         "::",
                                         "fe80::1",
                                         "fc00::1",
                                         "fd12:3456::1",
                                         "ff02::1",
                                         "::ffff:127.0.0.1",
                                         "::ffff:10.0.0.1",
                                         "64:ff9b::a9fe:a9fe",
                                         "2001:db8::1",
                                         "2002:7f00:1::1",
                                         "2001:0:4136:e378:8000:63bf:3fff:fdd2",
                                         "fec0::1",
                                         "100::1",
                                         "::ffff:169.254.169.254"};
    static const char *const open_[] = {
        "8.8.8.8",      "1.1.1.1",        "140.82.112.3",    "172.15.255.255",
        "172.32.0.1",   "100.63.255.255", "192.169.0.1",     "2606:4700:4700::1111",
        "2a00:1450::1", "::ffff:8.8.8.8", "64:ff9b::808:808"};
    for (size_t i = 0; i < sizeof closed / sizeof *closed; i++)
        CHECK(!is_public(closed[i]));
    for (size_t i = 0; i < sizeof open_ / sizeof *open_; i++)
        CHECK(is_public(open_[i]));
    struct sockaddr other = {.sa_family = AF_UNIX};
    CHECK(!st_proxy_public_address(&other));
}

static void test_relay(void) {
    int left[2], right[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, left) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, right) == 0);
    pid_t pid = fork();
    if (pid == 0) {
        close(left[0]);
        close(right[0]);
        st_proxy_relay(left[1], right[1]);
        _exit(0);
    }
    close(left[1]);
    close(right[1]);
    char buf[16] = "";
    CHECK(write(left[0], "ping", 4) == 4 && read(right[0], buf, 4) == 4);
    CHECK(write(right[0], "pong!", 5) == 5 && read(left[0], buf + 4, 5) == 5);
    CHECK_STR(buf, "pingpong!");
    /* One side finishes sending. The other can still answer. */
    shutdown(left[0], SHUT_WR);
    CHECK(read(right[0], buf, 1) == 0);
    CHECK(write(right[0], "late", 4) == 4 && read(left[0], buf, 4) == 4);
    close(right[0]);
    CHECK(read(left[0], buf, 1) == 0);
    close(left[0]);
    int ws = -1;
    CHECK(waitpid(pid, &ws, 0) == pid && ws == 0);
}

static void test_env(void) {
    st_strv env = {0};
    st_strv_add(&env, "PATH=/bin");
    st_strv_add(&env, "HTTPS_PROXY=http://elsewhere:1");
    st_strv_add(&env, "no_proxy=*");
    st_strv_add(&env, "HTTPS_PROXY_X=kept");
    st_proxy_env(&env, 4321);
    CHECK(st_strv_has(&env, "PATH=/bin") && st_strv_has(&env, "HTTPS_PROXY_X=kept"));
    CHECK(st_strv_has(&env, "HTTPS_PROXY=http://127.0.0.1:4321"));
    CHECK(st_strv_has(&env, "http_proxy=http://127.0.0.1:4321") && st_strv_has(&env, "no_proxy="));
    CHECK(!st_strv_has(&env, "HTTPS_PROXY=http://elsewhere:1") && !st_strv_has(&env, "no_proxy=*"));
    st_strv_free(&env);
    int port = 0, fd = st_proxy_listen(&port);
    CHECK(fd >= 0 && port > 0);
    close(fd);
}

void test_proxy(void) {
    test_requests();
    test_allowed();
    test_addresses();
    test_relay();
    test_env();
}
