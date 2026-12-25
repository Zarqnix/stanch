/* SPDX-License-Identifier: Apache-2.0 */
/* The host allowlist (DESIGN.md section 7.2): a small HTTP CONNECT proxy that runs
 * beside the sandbox, as a process of its own, for the length of one run. It is the
 * only thing the command can reach on the network. */
#ifndef STANCH_PROXY_H
#define STANCH_PROXY_H

#include "stanch/util.h"

#include <sys/socket.h>
#include <sys/types.h>

#define ST_PROXY_MAX_REQUEST 8192

typedef struct {
    char host[254]; /* lower case, without a final dot */
    int port;
    size_t used; /* length of the request, up to and including its empty line */
} st_connect_request;

typedef enum {
    ST_REQ_OK,
    ST_REQ_INCOMPLETE, /* more bytes are needed */
    ST_REQ_BAD,
    ST_REQ_NOT_CONNECT /* well formed, but not a request for a tunnel */
} st_req_result;

/* Reads "CONNECT host:port HTTP/1.x" and skips its headers. */
st_req_result st_proxy_parse(const char *data, size_t n, st_connect_request *out);
/* `allow` holds "host" (port 443) and "host:port" entries, as st_hosts_parse makes. */
bool st_proxy_allowed(const st_strv *allow, const char *host, int port);
/* False for loopback, private, link-local and other addresses that are not on the
 * public internet, such as a cloud provider's metadata service. */
bool st_proxy_public_address(const struct sockaddr *a);
/* Copies bytes both ways until both sides have finished. */
void st_proxy_relay(int a, int b);

/* The proxy process: argv is <listener fd> <report fd> <host>... */
int st_proxy_main(int argc, char **argv);

typedef struct {
    pid_t pid;
    int report;
} st_proxy;

/* Starts the proxy as a fresh copy of Stanch, which holds no key and none of the
 * caller's environment. `prefix` is a command to run it under, or NULL. Takes over
 * `listener`. */
bool st_proxy_start(st_proxy *p, const char *self, const st_strv *prefix, int listener,
                    const st_strv *allow, st_err *err);
/* Stops it. Returns how many connections it refused, or -1 if that is unknown. */
int64_t st_proxy_stop(st_proxy *p);

/* A listening socket on 127.0.0.1 with a port chosen by the system, or -1. */
int st_proxy_listen(int *port);
/* Adds the settings that make programs use the proxy to an environment. */
void st_proxy_env(st_strv *env, int port);

#endif
