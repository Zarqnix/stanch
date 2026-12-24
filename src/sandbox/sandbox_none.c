/* SPDX-License-Identifier: Apache-2.0 */
/* Placeholder until the Linux backend exists (Milestone 3). It can only refuse. */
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

char *st_sandbox_version(void) {
    return st_strdup("none");
}

bool st_sandbox_run(const st_sandbox_spec *spec, st_sandbox_result *out, st_err *err) {
    (void)spec;
    *out = (st_sandbox_result){.refusal_count = -1, .refusal_count_min = -1};
    return st_sandbox_probe(err);
}

bool st_sandbox_for_git(const char *common_dir, const char *tmp, const char *key_dir,
                        st_strv *prefix, st_err *err) {
    (void)common_dir, (void)tmp, (void)key_dir, (void)prefix;
    return st_sandbox_probe(err);
}

int st_sandbox_enter(int argc, char **argv) {
    (void)argc, (void)argv;
    return ST_EXIT_REFUSED;
}

int st_sandbox_marker(int argc, char **argv) {
    (void)argc, (void)argv;
    return ST_EXIT_REFUSED;
}
