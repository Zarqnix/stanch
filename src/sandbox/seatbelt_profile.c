/* SPDX-License-Identifier: Apache-2.0 */
#include "seatbelt_profile.h"

#include <stdlib.h>
#include <string.h>

/* What ordinary programs need from the system. None of it is personal data.
 * /System is listed in parts, because /System/Volumes/Data is another name for
 * the whole disk, including home directories. */
static const char system_rules[] =
    "(allow file-read* file-map-executable process-exec\n"
    "  (subpath \"/usr\") (subpath \"/bin\") (subpath \"/sbin\") (subpath \"/opt\")\n"
    "  (subpath \"/Applications\")\n"
    "  (subpath \"/System/Library\") (subpath \"/System/Applications\")\n"
    "  (subpath \"/System/Cryptexes\") (subpath \"/System/iOSSupport\")\n"
    "  (subpath \"/System/Volumes/Preboot/Cryptexes\")\n"
    "  (subpath \"/Library/Apple\") (subpath \"/Library/Developer\")\n"
    "  (subpath \"/Library/Frameworks\") (subpath \"/Library/Java\")\n"
    "  (subpath \"/Library/Perl\") (subpath \"/Library/Python\") (subpath \"/Library/Ruby\"))\n"
    "(allow file-read*\n"
    "  (literal \"/\") (subpath \"/private/etc\") (subpath \"/private/var/select\")\n"
    "  (subpath \"/private/var/db/timezone\") (literal \"/private/var/db/xcode_select_link\")\n"
    "  (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/autofs_nowait\")\n"
    "  (literal \"/dev/ptmx\") (subpath \"/dev/fd\")\n"
    /* Records that the licence was accepted. Without it, cc refuses to run. */
    "  (literal \"/Library/Preferences/com.apple.dt.Xcode.plist\"))\n"
    /* Where cc, git and python3 in /usr/bin find the real programs. Read only:
     * the same file steers them outside the sandbox. */
    "(allow file-read* (regex #\"^/private/var/folders/[^/]+/[^/]+/T/xcrun_db$\"))\n"
    "(allow file-read-metadata\n"
    "  (literal \"/dev\") (literal \"/etc\") (literal \"/var\") (literal \"/tmp\")\n"
    "  (literal \"/private\") (literal \"/private/var\") (literal \"/private/tmp\")\n"
    "  (literal \"/Library\") (literal \"/System\") (literal \"/System/Volumes\")\n"
    "  (literal \"/System/Volumes/Data\")\n"
    "  (literal \"/private/var/db\"))\n"
    "(allow file-read* file-write* (literal \"/dev/null\") (literal \"/dev/zero\")\n"
    "  (literal \"/dev/tty\") (literal \"/dev/stdin\") (literal \"/dev/stdout\")\n"
    "  (literal \"/dev/stderr\"))\n"
    "(allow file-ioctl (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/ptmx\"))\n"
    /* New terminals, for programs that open their own. Other windows' terminals
     * do not carry the extension and stay out of reach. */
    "(allow pseudo-tty)\n"
    "(allow file-write* (literal \"/dev/ptmx\"))\n"
    "(allow file-read* file-write* file-ioctl\n"
    "  (require-all (regex #\"^/dev/ttys[0-9]+$\") (extension \"com.apple.sandbox.pty\")))\n"
    "(allow process-fork)\n"
    "(allow process-info* (target same-sandbox))\n"
    "(allow signal (target same-sandbox))\n"
    /* Not kern.proc*: that reveals other programs' arguments and environment. */
    "(allow sysctl-read\n"
    "  (sysctl-name-prefix \"hw.\") (sysctl-name-prefix \"machdep.\")\n"
    "  (sysctl-name-prefix \"vm.\")\n"
    "  (sysctl-name \"kern.argmax\") (sysctl-name \"kern.bootargs\")\n"
    "  (sysctl-name \"kern.boottime\") (sysctl-name \"kern.hostname\")\n"
    "  (sysctl-name \"kern.iossupportversion\") (sysctl-name \"kern.maxfiles\")\n"
    "  (sysctl-name \"kern.maxfilesperproc\") (sysctl-name \"kern.maxproc\")\n"
    "  (sysctl-name \"kern.maxprocperuid\") (sysctl-name \"kern.ngroups\")\n"
    "  (sysctl-name \"kern.osproductversion\") (sysctl-name \"kern.osrelease\")\n"
    "  (sysctl-name \"kern.ostype\") (sysctl-name \"kern.osvariant_status\")\n"
    "  (sysctl-name \"kern.osversion\") (sysctl-name \"kern.secure_kernel\")\n"
    "  (sysctl-name \"kern.usrstack64\") (sysctl-name \"kern.version\")\n"
    "  (sysctl-name \"kern.willshutdown\") (sysctl-name \"kern.tcsm_available\")\n"
    "  (sysctl-name \"kern.tcsm_enable\") (sysctl-name \"security.mac.lockdown_mode_state\")\n"
    "  (sysctl-name \"sysctl.proc_cputype\") (sysctl-name \"sysctl.proc_translated\")\n"
    "  (sysctl-name \"user.cs_path\"))\n"
    /* User lookup, notifications and logging. Not the keychain, not
     * LaunchServices and not launchd: each could act outside the sandbox. */
    "(allow mach-lookup\n"
    "  (global-name \"com.apple.system.opendirectoryd.libinfo\")\n"
    "  (global-name \"com.apple.system.opendirectoryd.membership\")\n"
    "  (global-name \"com.apple.system.notification_center\")\n"
    "  (global-name \"com.apple.system.logger\") (global-name \"com.apple.logd\")\n"
    "  (global-name \"com.apple.logd.events\"))\n"
    "(allow ipc-posix-shm-read* (ipc-posix-name \"apple.shm.notification_center\"))\n"
    "(allow ipc-posix-sem)\n";

/* Every program opens this at startup. Refusing it silently keeps it out of the
 * count. */
static const char quiet_rules[] = "(deny file-read* file-write* file-ioctl"
                                  " (literal \"/dev/dtracehelper\") (with no-log))\n";

/* Files that can make other tools run programs later, wherever they are: Git and
 * editors also read them in subdirectories, and a directory can be moved. Each
 * entry is matched without regard to case, as macOS file systems do. The ending
 * is '$' (just this entry) or '/' (this entry and everything below it). */
static const char *const protected_entries[] = {".git$",
                                                ".git/config$",
                                                ".git/config.worktree$",
                                                ".git/commondir$",
                                                ".git/gitdir$",
                                                ".git/hooks/",
                                                ".git/info/",
                                                ".git/modules/",
                                                ".git/worktrees/",
                                                ".claude$",
                                                ".claude/settings.json$",
                                                ".claude/settings.local.json$",
                                                ".idea/",
                                                ".mcp.json$",
                                                ".stanch/",
                                                ".vscode/",
                                                "stanch.toml$",
                                                "stanch_receipt.json$"};

static const char *const home_secrets[] = {".aws", ".gnupg", ".kube", ".ssh"};

static void add_letter(st_buf *b, char c) {
    const char set[] = {'[', (char)(c - 'a' + 'A'), c, ']', '\0'};
    st_buf_str(b, set);
}

/* "/.git/config$" becomes "/[.][Gg][Ii][Tt]/[Cc]...$".
 *
 * macOS also treats a few other characters as equal to plain letters: long s
 * (two bytes), the Kelvin sign for k and the fi and st ligatures (three bytes
 * each). The rules cannot match those bytes reliably, so any bytes of the right
 * number are taken as the letter. */
static void add_pattern(st_buf *b, const char *entry) {
    st_buf_ch(b, '/');
    for (const char *p = entry; *p; p++) {
        bool last = p[1] == '\0';
        if (strncmp(p, "st", 2) == 0) {
            st_buf_str(b, "(([Ss]|..)[Tt]|...)");
            p++;
        } else if (strncmp(p, "fi", 2) == 0) {
            st_buf_str(b, "([Ff][Ii]|...)");
            p++;
        } else if (*p == 's') {
            st_buf_str(b, "([Ss]|..)");
        } else if (*p == 'k') {
            st_buf_str(b, "([Kk]|...)");
        } else if (*p >= 'a' && *p <= 'z') {
            add_letter(b, *p);
        } else if (*p == '.') {
            st_buf_str(b, "[.]");
        } else if (*p == '/' && last) {
            st_buf_str(b, "(/|$)");
        } else {
            st_buf_ch(b, *p);
        }
    }
}

static void add_param(st_strv *params, const char *name, const char *value) {
    st_strv_add(params, "-D");
    st_strv_take(params, st_asprintf("%s=%s", name, value));
}

static void add_list(st_buf *b, st_strv *params, const char *ops, char letter, const st_strv *l) {
    for (size_t i = 0; l && i < l->n; i++) {
        char *name = st_asprintf("%c%zu", letter, i);
        char *rule = st_asprintf("(allow %s (subpath (param \"%s\")))\n", ops, name);
        st_buf_str(b, rule);
        add_param(params, name, l->v[i]);
        free(rule);
        free(name);
    }
}

/* Programs look at each directory on the way to a path. This lets them see that
 * the directories exist, but not what is in them. */
static void add_ancestors(st_strv *out, const char *path) {
    for (const char *p = path + 1; *p; p++)
        if (*p == '/')
            st_strv_take(out, st_strndup(path, (size_t)(p - path)));
}

static void add_line(st_buf *b, const char *before, const char *middle, const char *after) {
    st_buf_str(b, before);
    st_buf_str(b, middle);
    st_buf_str(b, after);
}

static void add_network(st_buf *b, st_net_mode net, int proxy_port) {
    if (net == ST_NET_ALLOWLIST) {
        /* Only Stanch's proxy, which decides about hosts. Not even name look-ups. */
        char *rule = st_asprintf("(allow system-socket)\n"
                                 "(allow network-outbound (remote tcp \"localhost:%d\"))\n",
                                 proxy_port);
        st_buf_str(b, rule);
        free(rule);
    }
    if (net != ST_NET_ALLOW)
        return; /* denied by default */
    st_buf_str(b, "(allow system-socket)\n"
                  "(allow network-outbound (remote ip)"
                  " (literal \"/private/var/run/mDNSResponder\"))\n"
                  "(allow network-inbound network-bind (local ip))\n"
                  "(allow mach-lookup (global-name \"com.apple.SystemConfiguration.configd\")\n"
                  "  (global-name \"com.apple.SystemConfiguration.DNSConfiguration\")\n"
                  "  (global-name \"com.apple.dnssd.service\")\n"
                  "  (global-name \"com.apple.trustd\") (global-name \"com.apple.trustd.agent\")\n"
                  "  (global-name \"com.apple.networkd\"))\n");
}

void st_profile_command(const st_profile_spec *s, st_buf *b, st_strv *params) {
    char *msg = st_asprintf("(with message \"%s\")", s->tag);
    add_line(b, "(version 1)\n(deny default ", msg, ")\n");
    st_buf_str(b, system_rules);
    add_network(b, s->policy->net, s->proxy_port);

    static const char read_ops[] = "file-read* file-map-executable process-exec";
    static const char write_ops[] =
        "file-read* file-write* file-link file-map-executable process-exec";
    add_param(params, "WORKSPACE", s->workspace);
    add_param(params, "TMP", s->private_tmp);
    add_param(params, "SELF", s->self);
    add_line(b, "(allow ", s->policy->workspace_writable ? write_ops : read_ops,
             " (subpath (param \"WORKSPACE\")))\n");
    add_line(b, "(allow ", write_ops, " (subpath (param \"TMP\")))\n");
    add_line(b, "(allow ", read_ops, " (literal (param \"SELF\")))\n");
    /* Sockets that programs make for their own use. */
    st_buf_str(b, "(allow system-socket (socket-domain AF_UNIX))\n"
                  "(allow network-bind network-inbound network-outbound"
                  " (subpath (param \"TMP\")))\n");
    if (s->git_dir) {
        add_param(params, "GITDIR", s->git_dir);
        st_buf_str(b, "(allow file-read* (subpath (param \"GITDIR\")))\n");
    }
    add_list(b, params, read_ops, 'R', s->read);
    add_list(b, params, write_ops, 'W', s->write);
    if (s->tty) {
        add_param(params, "TTY", s->tty);
        st_buf_str(b, "(allow file-read* file-write* file-ioctl (literal (param \"TTY\")))\n");
    }
    st_strv up = {0};
    add_ancestors(&up, s->workspace);
    add_ancestors(&up, s->private_tmp);
    add_ancestors(&up, s->self);
    if (s->git_dir)
        add_ancestors(&up, s->git_dir);
    for (size_t i = 0; s->read && i < s->read->n; i++)
        add_ancestors(&up, s->read->v[i]);
    for (size_t i = 0; s->write && i < s->write->n; i++)
        add_ancestors(&up, s->write->v[i]);
    st_strv_add(&up, s->home);
    /* The user redirected these to the command, so it can use them already. Since
     * macOS 27, asking for their size and type also needs permission. */
    for (size_t i = 0; s->streams && i < s->streams->n; i++)
        st_strv_add(&up, s->streams->v[i]);
    st_strv_sort_unique(&up);
    for (size_t i = 0; i < up.n; i++) {
        char *name = st_asprintf("A%zu", i);
        add_line(b, "(allow file-read-metadata (literal (param \"", name, "\")))\n");
        add_param(params, name, up.v[i]);
        free(name);
    }
    st_strv_free(&up);

    /* The last matching rule wins, so everything below overrides the above. */
    add_line(b, "(deny file-write* (literal (param \"TMP\")) ", msg, ")\n");
    st_buf_str(b, "(deny file-write* file-link");
    for (size_t i = 0; i < sizeof protected_entries / sizeof *protected_entries; i++) {
        st_buf_str(b, "\n  (regex #\"");
        add_pattern(b, protected_entries[i]);
        st_buf_str(b, "\")");
    }
    add_line(b, "\n  ", msg, ")\n");
    st_buf_str(b, "(deny file-read-data file-read-xattr file-write* file-link process-exec\n"
                  "  (regex #\"/[.][Ee][Nn][Vv]([.][^/]*)?(/|$)\") ");
    add_line(b, "", msg, ")\n");
    for (size_t i = 0; i < s->policy->env_templates.n; i++) {
        /* Names hold only letters, digits, '.', '-' and '_'. */
        const char *name = s->policy->env_templates.v[i];
        /* A general allow does not override a specific deny, so name the same
         * operations as above. */
        st_buf_str(b, "(allow file-read-data file-read-xattr (require-all (subpath (param "
                      "\"WORKSPACE\")) (regex #\"/");
        for (; *name; name++)
            add_line(b, *name == '.' ? "[" : "", (const char[]){*name, '\0'},
                     *name == '.' ? "]" : "");
        st_buf_str(b, "$\")))\n");
    }
    add_param(params, "KEYS", s->key_dir);
    st_buf_str(b, "(deny file-read* file-write* file-link process-exec (subpath (param \"KEYS\"))");
    for (size_t i = 0; i < sizeof home_secrets / sizeof *home_secrets; i++) {
        char *name = st_asprintf("H%zu", i), *path = st_asprintf("%s/%s", s->home, home_secrets[i]);
        add_line(b, " (subpath (param \"", name, "\"))");
        add_param(params, name, path);
        free(path);
        free(name);
    }
    add_line(b, " ", msg, ")\n");
    /* TIOCSTI types into the terminal, as if the user had. */
    st_buf_str(b, "(deny file-ioctl (ioctl-command TIOCSTI) ");
    add_line(b, "", msg, ")\n");
    st_buf_str(b, quiet_rules);
    free(msg);
}

void st_profile_git(const char *tag, const char *common_dir, const char *tmp, const char *key_dir,
                    st_buf *b, st_strv *params) {
    add_line(b, "(version 1)\n(deny default (with message \"", tag, "\"))\n");
    st_buf_str(b, system_rules);
    char *lfs = st_asprintf("%s/lfs", common_dir);
    add_param(params, "TMP", tmp);
    add_param(params, "LFS", lfs);
    add_param(params, "KEYS", key_dir);
    /* Git reads the user's settings, the repository and any file in the work tree. */
    st_buf_str(b,
               "(allow file-read* file-map-executable process-exec)\n"
               "(allow file-write* file-link (subpath (param \"TMP\")) (subpath (param \"LFS\")))\n"
               "(deny file-read* file-write* file-link (subpath (param \"KEYS\")))\n");
    st_buf_str(b, quiet_rules);
    free(lfs);
}

void st_profile_proxy(const char *home, const char *key_dir, st_buf *b, st_strv *params) {
    add_param(params, "KEYS", key_dir);
    st_buf_str(b, "(version 1)\n(allow default)\n"
                  "(deny file-write*)\n(allow file-write* (literal \"/dev/null\"))\n"
                  "(deny file-read* (subpath (param \"KEYS\"))");
    for (size_t i = 0; i < sizeof home_secrets / sizeof *home_secrets; i++) {
        char *name = st_asprintf("H%zu", i), *path = st_asprintf("%s/%s", home, home_secrets[i]);
        add_line(b, " (subpath (param \"", name, "\"))");
        add_param(params, name, path);
        free(path);
        free(name);
    }
    st_buf_str(b, ")\n");
    st_buf_str(b, quiet_rules);
}

void st_profile_marker(const char *tag, const char *markers, st_buf *b, st_strv *params) {
    add_param(params, "MARKERS", markers);
    st_buf_str(b, "(version 1)\n(allow default)\n"
                  "(deny file-read-data (subpath (param \"MARKERS\"))");
    add_line(b, " (with message \"", tag, "\"))\n");
    st_buf_str(b, quiet_rules);
}
