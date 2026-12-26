/* SPDX-License-Identifier: Apache-2.0 */
#include "test.h"

int checks_run, checks_failed;

int main(void) {
    test_random();
    test_util();
    test_json();
    test_crypto();
    test_receipt();
    test_policy();
    test_cli();
    test_sandbox();
    test_protect();
    test_linux();
    test_proxy();
    test_tools();
    test_leash();
    printf("unit tests: %d checks, %d failed\n", checks_run, checks_failed);
    return checks_failed ? 1 : 0;
}
