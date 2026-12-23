/* SPDX-License-Identifier: MIT
 * For source checks only. The lab prepares the workspace and protected parents. */
#ifndef LURKER_TEST_SCRATCH_H
#define LURKER_TEST_SCRATCH_H
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __APPLE__
#define LAB_BASE "/opt/srv/build/lurker"
#else
#define LAB_BASE "/srv/build/lurker"
#endif

static inline const char *lab_scratch(void) {
    struct stat st;
    const char *dir = getenv("TMPDIR");
    if (geteuid() != getuid())
        return NULL;
    if (geteuid() == 0) {
        char parent[] = LAB_BASE "/protected";
        while (*parent) {
            if (lstat(parent, &st) || !S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 0022))
                return NULL;
            *strrchr(parent, '/') = 0;
        }
        dir = LAB_BASE "/protected/tmp";
    } else if (!dir || !*dir || !strcmp(dir, "/tmp") || !strcmp(dir, "/var/tmp")
               || !strcmp(dir, "/private/tmp")
               || !strncmp(dir, "/var/folders/", 13) || !strncmp(dir, "/private/var/folders/", 21)) {
        dir = LAB_BASE "/workspace/tmp";
    }
    if (*dir != '/' || (mkdir(dir, 0700) && errno != EEXIST))
        return NULL;
    if (lstat(dir, &st) || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0777) != 0700)
        return NULL;
    return dir;
}

static inline int lab_template(char path[PATH_MAX], const char *name) {
    const char *dir = lab_scratch();
    if (!dir)
        return 0;
    int n = snprintf(path, PATH_MAX, "%s/%s", dir, name);
    return n > 0 && n < PATH_MAX;
}
#undef LAB_BASE
#endif
