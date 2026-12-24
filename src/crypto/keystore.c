/* SPDX-License-Identifier: Apache-2.0 */
#include "crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __APPLE__
#define KEY_SUBDIR "Library/Application Support/stanch"
#else
#define KEY_SUBDIR ".config/stanch"
#endif

#define KEY_FILE_MAX 65536

char *st_key_dir(st_err *err) {
    const char *home = getenv("HOME");
    if (!home || home[0] != '/') {
        const struct passwd *pw = getpwuid(geteuid());
        home = pw ? pw->pw_dir : NULL;
    }
    if (!home || home[0] != '/') {
        st_err_set(err, "cannot find the home directory");
        return NULL;
    }
    return st_asprintf("%s/%s", home, KEY_SUBDIR);
}

static bool make_dirs(const char *dir) {
    char *p = st_strdup(dir);
    for (char *s = p + 1; *s; s++) {
        if (*s != '/')
            continue;
        *s = '\0';
        if (mkdir(p, 0700) != 0 && errno != EEXIST) {
            free(p);
            return false;
        }
        *s = '/';
    }
    bool ok = mkdir(p, 0700) == 0 || errno == EEXIST;
    free(p);
    return ok;
}

static bool private_to_us(const struct stat *sb) {
    return sb->st_uid == geteuid() && (sb->st_mode & 077) == 0;
}

/* Writes the complete key under a temporary name, then links it into place.
 * link() fails if another process won the race, and its key is used instead. */
static bool create_key(int dirfd, st_err *err) {
    st_buf enc = {0};
    if (!st_signer_generate(&enc, err))
        return false;
    uint8_t rnd[8];
    char suffix[17];
    st_random(rnd, sizeof rnd);
    st_hex(rnd, sizeof rnd, suffix);
    char *tmp = st_asprintf(".key-%s", suffix);
    bool ok = st_write_atomic(dirfd, tmp, enc.p, enc.len, 0600, err);
    if (ok) {
        if (linkat(dirfd, tmp, dirfd, st_key_file_name, 0) != 0 && errno != EEXIST) {
            st_err_set(err, "cannot store the signing key: %s", strerror(errno));
            ok = false;
        }
        unlinkat(dirfd, tmp, 0);
    }
    /* Clear through a volatile pointer so the write is not optimized away. */
    for (volatile char *p = enc.p; p < enc.p + enc.len; p++)
        *p = 0;
    st_buf_free(&enc);
    free(tmp);
    return ok;
}

st_signer *st_keystore_open(const char *dir, st_err *err) {
    if (!make_dirs(dir)) {
        st_err_set(err, "cannot create %s: %s", dir, strerror(errno));
        return NULL;
    }
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat sb;
    if (dirfd < 0 || fstat(dirfd, &sb) != 0) {
        st_err_set(err, "cannot open %s: %s", dir, strerror(errno));
        if (dirfd >= 0)
            close(dirfd);
        return NULL;
    }
    st_signer *signer = NULL;
    int fd = -1;
    if (!private_to_us(&sb)) {
        st_err_set(err, "%s must be owned by you with mode 0700", dir);
        goto out;
    }
    const int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    fd = openat(dirfd, st_key_file_name, flags);
    if (fd < 0 && errno == ENOENT) {
        if (!create_key(dirfd, err))
            goto out;
        fd = openat(dirfd, st_key_file_name, flags);
    }
    if (fd < 0 || fstat(fd, &sb) != 0) {
        st_err_set(err, "cannot open the signing key in %s: %s", dir, strerror(errno));
        goto out;
    }
    if (!S_ISREG(sb.st_mode) || !private_to_us(&sb)) {
        st_err_set(err, "%s/%s must be a file owned by you with mode 0600", dir, st_key_file_name);
        goto out;
    }
    char raw[KEY_FILE_MAX];
    size_t n = 0;
    ssize_t r;
    while (n < sizeof raw && (r = read(fd, raw + n, sizeof raw - n)) != 0) {
        if (r < 0) {
            if (errno == EINTR)
                continue;
            st_err_set(err, "cannot read the signing key: %s", strerror(errno));
            goto out;
        }
        n += (size_t)r;
    }
    signer = st_signer_decode(raw, n, err);
    for (volatile char *p = raw; p < raw + n; p++)
        *p = 0;
out:
    if (fd >= 0)
        close(fd);
    close(dirfd);
    return signer;
}
