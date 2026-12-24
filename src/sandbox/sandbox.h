/* SPDX-License-Identifier: Apache-2.0 */
#ifndef STANCH_SANDBOX_H
#define STANCH_SANDBOX_H

#include "stanch/util.h"

/* One-line description of the backend, for --version. */
char *st_sandbox_describe(void);

/* Checks that containment can be enforced here. On failure `err` explains why
 * and the caller must exit with ST_EXIT_REFUSED without starting anything. */
bool st_sandbox_probe(st_err *err);

#endif
