/* Login-only R03 recovery. Never look up a dead FUSE path or force a busy mount. */
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

_Static_assert(sizeof(fsid_t) == 8, "FreeBSD filesystem ID");
_Static_assert((MNT_BYFSID & MNT_FORCE) == 0, "ordinary unmount only");

static int cached(const char *source, const char *point, const fsid_t *id)
{
    struct statfs *rows;
    int count = getmntinfo(&rows, MNT_NOWAIT);
    if (count < 1 || count > 65536)
        return -1;
    int matches = 0;
    for (int i = 0; i < count; ++i) {
        const struct statfs *row = &rows[i];
        if (!memchr(row->f_mntonname, 0, sizeof(row->f_mntonname)) ||
            !memchr(row->f_mntfromname, 0, sizeof(row->f_mntfromname)) ||
            !memchr(row->f_fstypename, 0, sizeof(row->f_fstypename)))
            return -1;
        int same_target = !strcmp(row->f_mntonname, point);
        int same_source = !strcmp(row->f_mntfromname, source);
        int same_id = !memcmp(&row->f_fsid, id, sizeof(*id));
        if (!strncmp(row->f_mntonname, point, strlen(point)) && row->f_mntonname[strlen(point)] == '/')
            return -1;
        if (!same_target && !same_source && !same_id)
            continue;
        if (!same_target || !same_source || !same_id || ++matches != 1 ||
            row->f_owner != getuid() || (row->f_flags & MNT_RDONLY) || strcmp(row->f_fstypename, "fusefs"))
            return -1;
    }
    return matches;
}

int release_crash(const char *source, const char *point, const unsigned char *fsid,
                  const unsigned char *boot, int release)
{
    unsigned char current[16];
    size_t size = sizeof(current);
    if (!getuid() || getuid() != geteuid() ||
        sysctlbyname("kern.boot_id", current, &size, NULL, 0) || size != sizeof(current) ||
        memcmp(current, boot, sizeof(current)))
        return ESTALE;
    fsid_t id;
    memcpy(&id, fsid, sizeof(id));
    int state = cached(source, point, &id);
    if (state < 0)
        return ESTALE;
    if (release && state) {
        char name[48];
        snprintf(name, sizeof(name), "FSID:%d:%d", id.val[0], id.val[1]);
        if (unmount(name, MNT_BYFSID))
            return errno;
    }
    return cached(source, point, &id) == 0 ? 0 : EBUSY;
}
