/* SPDX-License-Identifier: Apache-2.0 */
#include "src/sandbox/protect.h"
#include "test.h"

#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char *top;

static char *at(const char *name) {
    static char path[8][4096];
    static int next;
    char *p = path[next++ % 8];
    snprintf(p, sizeof path[0], "%s/%s", top, name);
    return p;
}

/* Creates a file, or a directory if the name ends in '/'. */
static void make(const char *name) {
    char *p = at(name);
    for (char *slash = p + strlen(top) + 1; (slash = strchr(slash, '/')) != NULL; slash++) {
        *slash = '\0';
        mkdir(p, 0700);
        *slash = '/';
    }
    if (p[strlen(p) - 1] == '/')
        return;
    int fd = open(p, O_WRONLY | O_CREAT, 0600);
    CHECK(fd >= 0 && write(fd, "x", 1) == 1);
    close(fd);
}

static bool exists(const char *name) {
    struct stat sb;
    return lstat(at(name), &sb) == 0;
}

static int entry_remove(const char *path, const struct stat *sb, int type, struct FTW *ftw) {
    (void)sb, (void)type, (void)ftw;
    return remove(path);
}

static void begin(void) {
    char made[] = "/tmp/stanch-unit-XXXXXX";
    CHECK(mkdtemp(made) != NULL);
    top = realpath(made, NULL);
}
static void end(void) {
    nftw(top, entry_remove, 16, FTW_DEPTH | FTW_PHYS);
    free(top);
}

/* The kind of protection, or -1. */
static int kind(const st_shields *s, const char *name) {
    const char *path = at(name);
    for (size_t i = 0; i < s->n; i++)
        if (strcmp(s->v[i].path, path) == 0)
            return (int)s->v[i].kind;
    return -1;
}

static void test_scan(void) {
    begin();
    static const char *const files[] = {".env",
                                        "a/.env.local",
                                        "a/b/.ENV",
                                        ".env.example",
                                        ".envrc",
                                        "src/main.c",
                                        ".git/config",
                                        ".git/HEAD",
                                        ".git/hooks/x",
                                        ".vscode/tasks.json",
                                        "sub/.git/config",
                                        "module/.git",
                                        ".claude/notes",
                                        ".claude/settings.json",
                                        "deep/.MCP.json",
                                        "a/stanch.toml",
                                        "secrets/dev",
                                        "venv/.env/bin/python"};
    for (size_t i = 0; i < sizeof files / sizeof *files; i++)
        make(files[i]);
    CHECK(symlink("secrets/dev", at(".env.linked")) == 0);
    CHECK(symlink("/etc/hostname", at("a/.env.outside")) == 0);
    CHECK(link(at(".env"), at("innocent")) == 0);
    CHECK(link(at(".git/config"), at("src/config-link")) == 0);
    make("locked/");
    make("locked/.env");
    CHECK(chmod(at("locked"), 0) == 0);

    st_strv templates = {0};
    st_strv_add(&templates, ".env.example");
    st_shields s = {0};
    st_err err;
    CHECK(st_shields_scan(top, true, &templates, &s, &err));
    static const char *const secret[] = {".env",        "a/.env.local", "a/b/.ENV",   "venv/.env",
                                         "secrets/dev", "innocent",     ".env.linked"};
    for (size_t i = 0; i < sizeof secret / sizeof *secret; i++)
        CHECK(kind(&s, secret[i]) == ST_SHIELD_SECRET);
    if (geteuid() != 0)
        CHECK(kind(&s, "locked") == ST_SHIELD_SECRET);
    static const char *const kept[] = {
        ".git/config",           ".git/hooks",      ".vscode",
        ".claude/settings.json", "sub/.git/config", "module/.git",
        "deep/.MCP.json",        "a/stanch.toml",   "src/config-link"};
    for (size_t i = 0; i < sizeof kept / sizeof *kept; i++)
        CHECK(kind(&s, kept[i]) == ST_SHIELD_READONLY);
    CHECK(kind(&s, ".git") == ST_SHIELD_PINNED);
    CHECK(kind(&s, "sub/.git") == ST_SHIELD_PINNED);
    CHECK(kind(&s, ".claude") == ST_SHIELD_PINNED);
    static const char *const plain[] = {".env.example",  ".envrc",  "src/main.c",   ".git/HEAD",
                                        ".claude/notes", "secrets", "venv/.env/bin"};
    for (size_t i = 0; i < sizeof plain / sizeof *plain; i++)
        CHECK(kind(&s, plain[i]) == -1);
    for (size_t i = 0; i < s.n; i++)
        CHECK(strncmp(s.v[i].path, top, strlen(top)) == 0); /* never /etc/hostname */
    st_shields_free(&s);

    /* Nothing can be changed in a read-only workspace, so only secrets matter. */
    CHECK(st_shields_scan(top, false, &templates, &s, &err));
    CHECK(kind(&s, ".env") == ST_SHIELD_SECRET && kind(&s, ".git/config") == -1);
    st_shields_free(&s);
    /* A single file can be granted by a policy. */
    CHECK(st_shields_scan(at(".env"), true, NULL, &s, &err) && s.n == 1);
    st_shields_free(&s);
    CHECK(!st_shields_scan(at("missing"), true, NULL, &s, &err));
    st_strv_free(&templates);
    chmod(at("locked"), 0700);
    end();
}

static void test_placeholders(void) {
    begin();
    make(".git/config");
    make(".vscode/mine.json");
    st_placeholders p = {0};
    st_shields s = {0};
    st_buf ignore = {0};
    st_err err;
    CHECK(st_placeholders_make(top, &p, &s, &ignore, &err));
    static const char *const made[] = {".idea",
                                       ".stanch",
                                       ".mcp.json",
                                       "stanch.toml",
                                       ".git/hooks",
                                       ".git/modules",
                                       ".claude/settings.json",
                                       "stanch_receipt.json"};
    for (size_t i = 0; i < sizeof made / sizeof *made; i++)
        CHECK(exists(made[i]) && kind(&s, made[i]) == ST_SHIELD_READONLY);
    CHECK(kind(&s, ".vscode") == -1); /* it was there already */
    CHECK(!exists(".git/commondir"));
    CHECK(strstr(ignore.p, "/.mcp.json\n") && strstr(ignore.p, "/.claude/settings.json\n"));
    CHECK(!strstr(ignore.p, ".git/") && !strstr(ignore.p, ".idea"));
    make(".claude/notes.md"); /* ordinary work, which must survive */
    st_placeholders_remove(&p);
    for (size_t i = 0; i < sizeof made / sizeof *made; i++)
        CHECK(!exists(made[i]));
    CHECK(exists(".claude/notes.md") && exists(".vscode/mine.json") && exists(".git/config"));
    st_buf_free(&ignore);
    st_shields_free(&s);
    end();

    /* Outside a repository, nobody may start one. */
    begin();
    CHECK(st_placeholders_make(top, &p, &s, &ignore, &err));
    CHECK(kind(&s, ".git") == ST_SHIELD_READONLY);
    st_placeholders_remove(&p);
    CHECK(!exists(".git") && !exists(".claude"));
    st_buf_free(&ignore);
    st_shields_free(&s);
    end();
}

static void test_sweep(void) {
    begin();
    make(".git/config");
    make("old/.vscode/settings.json");
    make("src/a.c");
    st_shields before = {0};
    st_strv renamed = {0};
    st_err err;
    CHECK(st_shields_scan(top, true, NULL, &before, &err));
    CHECK(st_shields_sweep(top, &before, &renamed, &err) && renamed.n == 0);

    make("new/.vscode/tasks.json");
    make("new/.git/config");
    make(".git/commondir");
    make("new/.env");
    make("new/.claude/notes");
    make("x/.claude/settings.json");
    make("x/.mcp.json.stanch-blocked"); /* the name to use is taken */
    make("x/.mcp.json");
    CHECK(symlink("src", at(".idea")) == 0);
    make("shut/.vscode/tasks.json");
    CHECK(chmod(at("shut"), 0) == 0);
    CHECK(rename(at("old"), at("moved")) == 0); /* the same files elsewhere are fine */
    CHECK(st_shields_sweep(top, &before, &renamed, &err));
    CHECK(renamed.n == 7);
    static const char *const gone[] = {
        "new/.vscode", "new/.git",    ".git/commondir", ".idea", "x/.claude/settings.json",
        "x/.mcp.json", "shut/.vscode"};
    for (size_t i = 0; i < sizeof gone / sizeof *gone; i++)
        CHECK(!exists(gone[i]) && st_strv_has(&renamed, at(gone[i])));
    CHECK(exists("new/.vscode.stanch-blocked/tasks.json")); /* nothing is lost */
    CHECK(exists("x/.mcp.json.stanch-blocked-1"));
    static const char *const kept[] = {"src/a.c", "new/.env", "new/.claude/notes",
                                       "moved/.vscode/settings.json", ".git/config"};
    for (size_t i = 0; i < sizeof kept / sizeof *kept; i++)
        CHECK(exists(kept[i]));
    st_strv_free(&renamed);
    CHECK(st_shields_sweep(top, &before, &renamed, &err) && renamed.n == 0);
    st_strv_free(&renamed);
    st_shields_free(&before);

    /* Something hidden very deep stops neither the scan nor the sweep. */
    char deep[2 * 260 + 1] = "";
    for (int i = 0; i < 250; i++)
        strcat(deep, "d/");
    make(deep);
    make("zz/.vscode/a");
    CHECK(st_shields_scan(top, true, NULL, &before, &err));
    st_shields_free(&before);
    CHECK(st_shields_sweep(top, &before, &renamed, &err) && !exists("zz/.vscode"));
    st_strv_free(&renamed);
    end();
}

void test_protect(void) {
    test_scan();
    test_placeholders();
    test_sweep();
}
