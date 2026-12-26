/* SPDX-License-Identifier: Apache-2.0 */
#ifndef STANCH_TEST_H
#define STANCH_TEST_H

#include <stdio.h>
#include <string.h>

extern int checks_run, checks_failed;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        checks_run++;                                                                              \
        if (!(cond)) {                                                                             \
            checks_failed++;                                                                       \
            fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #cond);                     \
        }                                                                                          \
    } while (0)

#define CHECK_STR(got, want)                                                                       \
    do {                                                                                           \
        const char *g_ = (got), *w_ = (want);                                                      \
        checks_run++;                                                                              \
        if (!g_ || strcmp(g_, w_) != 0) {                                                          \
            checks_failed++;                                                                       \
            fprintf(stderr, "%s:%d: got  %s\n  want %s\n", __FILE__, __LINE__, g_ ? g_ : "(null)", \
                    w_);                                                                           \
        }                                                                                          \
    } while (0)

void test_random(void);
void test_util(void);
void test_json(void);
void test_crypto(void);
void test_receipt(void);
void test_policy(void);
void test_cli(void);
void test_sandbox(void);
void test_protect(void);
void test_linux(void);
void test_proxy(void);
void test_tools(void);
void test_leash(void);

#endif
