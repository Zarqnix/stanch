/* SPDX-License-Identifier: Apache-2.0 */
/* Placeholder until the macOS (Milestone 2) and Linux (Milestone 3) backends
 * exist. It can only refuse. */
#include "sandbox.h"

#ifdef __linux__
#include <sys/syscall.h>
#include <unistd.h>
#endif

char *st_sandbox_describe(void) {
#ifdef __linux__
    /* landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION) */
    long abi = syscall(444, NULL, (size_t)0, 1U);
    if (abi > 0)
        return st_asprintf("none in this build (kernel offers Landlock ABI %ld)", abi);
    return st_strdup("none in this build (kernel does not offer Landlock)");
#else
    return st_strdup("none in this build (Seatbelt support is planned)");
#endif
}

bool st_sandbox_probe(st_err *err) {
    st_err_set(err, "this build has no sandbox backend for this platform yet");
    return false;
}
