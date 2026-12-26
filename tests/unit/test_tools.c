/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/tools.h"
#include "test.h"

#include <stdlib.h>
#include <unistd.h>

/* The folder where a program was found, or "" if it was not. */
static char *found_in(const char *path, const char *workspace) {
    st_strv workspaces = {0};
    char *file = NULL, *dirs = NULL;
    if (workspace)
        st_tools_add_workspace(&workspaces, workspace);
    const bool ok = st_tools_find("env", path, &workspaces, &file, &dirs);
    CHECK(ok == (file != NULL) && ok == (dirs != NULL));
    free(file);
    st_strv_free(&workspaces);
    return ok ? dirs : st_strdup("");
}

static void check(const char *path, const char *workspace, const char *want) {
    char *got = found_in(path, workspace);
    CHECK_STR(got, want);
    free(got);
}

void test_tools(void) {
    check("/usr/bin", NULL, "/usr/bin");
    check("/usr/bin", "/usr/bin/..", "");
    check("/usr/bin", "/", "/usr/bin"); /* the root says nothing about where commands wrote */
    check("/usr/bin", "/no/such/folder", "/usr/bin");
    check(NULL, NULL, "");
    check("", NULL, "");
    check(":", NULL, "");
    check("bin:./bin:../usr/bin:usr/bin", NULL, "");
    check("/tmp:/usr/bin", NULL, "/usr/bin");
    check("/usr/bin/../../tmp:/usr/bin:", NULL, "/usr/bin");
    check("/no/such/folder:/usr/bin", NULL, "/usr/bin");
    check("/usr/bin/env:/usr/bin", NULL, "/usr/bin"); /* a file is no folder */

    char dir[] = "/tmp/stanch-unit-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char *link = st_asprintf("%s/env", dir), *path = st_asprintf("%s:/usr/bin", dir);
    CHECK(symlink("/usr/bin/env", link) == 0);
    check(path, NULL, "/usr/bin");
    CHECK(unlink(link) == 0 && rmdir(dir) == 0);
    free(link);
    free(path);

    char *self = st_self_path();
    CHECK(self && self[0] == '/' && strstr(self, "unit_tests"));
    free(self);
}
