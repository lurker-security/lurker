/* Read-only native mount identity for a descriptor held by the login user.
 * Compile on the selected host. No mount, unmount, credential or root API. */
#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__NetBSD__)
#include <sys/statvfs.h>
typedef struct statvfs lab_mount;
#define LAB_FSTAT fstatvfs
#define LAB_FSID f_fsidx
#define LAB_FLAGS f_flag
#define LAB_RDONLY ST_RDONLY
#define LAB_NOWAIT ST_NOWAIT
#else
#include <sys/mount.h>
typedef struct statfs lab_mount;
#define LAB_FSTAT fstatfs
#define LAB_FSID f_fsid
#define LAB_FLAGS f_flags
#define LAB_RDONLY MNT_RDONLY
#define LAB_NOWAIT MNT_NOWAIT
#endif

#if defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
#include <signal.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#if defined(__FreeBSD__)
#include <sys/user.h>
#elif defined(__NetBSD__)
#include <sys/lwp.h>
#endif
#endif

static int quoted(char *out, size_t size, const char *value, size_t bound)
{
    size_t used = 0, length = strnlen(value, bound);
    if (length == bound || size < 3) return -1;
    out[used++] = '"';
    for (size_t n = 0; n < length; n++) {
        unsigned char c = (unsigned char)value[n];
        if (size - used < 8) return -1;
        if (c == '"' || c == '\\') { out[used++] = '\\'; out[used++] = (char)c; }
        else if (c < 32) { used += (size_t)snprintf(out + used, size - used, "\\u%04x", c); }
        else out[used++] = (char)c;
    }
    out[used++] = '"'; out[used] = 0;
    return 0;
}

static void fsid_hex(char *out, const void *identity, size_t bytes)
{
    const unsigned char *data = identity;
    for (size_t n = 0; n < bytes; n++) snprintf(out + 2*n, 3, "%02x", data[n]);
}

int lurker_lab_mount_probe(int descriptor, char *output, size_t capacity)
{
    lab_mount held, selected, *rows;
    struct stat info;
    if (fstat(descriptor, &info) || !(S_ISDIR(info.st_mode) || S_ISREG(info.st_mode))
        || LAB_FSTAT(descriptor, &held)) return EINVAL;
    int count = getmntinfo(&rows, LAB_NOWAIT);
    if (count <= 0 || count > 65536) return EIO;
    unsigned matches = 0;
    for (int n = 0; n < count; n++) {
        if (!strcmp(rows[n].f_mntonname, held.f_mntonname)) {
            selected = rows[n]; matches++;
        }
    }
    if (matches != 1 || strcmp(selected.f_mntfromname, held.f_mntfromname)
        || strcmp(selected.f_fstypename, held.f_fstypename)
        || !!(selected.LAB_FLAGS & LAB_RDONLY) != !!(held.LAB_FLAGS & LAB_RDONLY)) return ESTALE;
    char held_id[2*sizeof(held.LAB_FSID)+1], table_id[2*sizeof(selected.LAB_FSID)+1];
    fsid_hex(held_id, &held.LAB_FSID, sizeof(held.LAB_FSID));
    fsid_hex(table_id, &selected.LAB_FSID, sizeof(selected.LAB_FSID));
    char source[6*sizeof(held.f_mntfromname)+3], target[6*sizeof(held.f_mntonname)+3];
    char filesystem[6*sizeof(held.f_fstypename)+3];
    if (quoted(source,sizeof(source),held.f_mntfromname,sizeof(held.f_mntfromname))
        || quoted(target,sizeof(target),held.f_mntonname,sizeof(held.f_mntonname))
        || quoted(filesystem,sizeof(filesystem),held.f_fstypename,sizeof(held.f_fstypename))) return EOVERFLOW;
    int length = snprintf(output,capacity,
        "{\"held_fsid\":\"%s\",\"table_fsid\":\"%s\",\"source\":%s,\"mountpoint\":%s,\"filesystem\":%s,\"readonly\":%s}",
        held_id,table_id,source,target,filesystem,(held.LAB_FLAGS & LAB_RDONLY) ? "true" : "false");
    if (length < 0 || (size_t)length >= capacity) return EOVERFLOW;
    return 0;
}

/* Use the kernel's cached table. Opening a dead FUSE mount can block. */
int lurker_lab_mount_present(const char *target)
{
    lab_mount *rows;
    int count = getmntinfo(&rows, LAB_NOWAIT);
    if (count <= 0 || count > 65536) return -EIO;
    int found = 0;
    for (int n = 0; n < count; n++) {
        if (!strcmp(rows[n].f_mntonname, target)) found++;
    }
    return found <= 1 ? found : -ESTALE;
}

#if defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
int lurker_lab_process_probe(int pid, char *output, size_t capacity)
{
    if (pid <= 1) return EINVAL;
#if defined(__FreeBSD__)
    struct kinfo_proc info;
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
#elif defined(__NetBSD__)
    struct kinfo_proc2 info;
    int mib[] = {CTL_KERN, KERN_PROC2, KERN_PROC_PID, pid, sizeof(info), 1};
#else
    struct kinfo_proc info;
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid, sizeof(info), 1};
#endif
    size_t length;
    int status;
    do {
        length = sizeof(info);
        status = sysctl(mib, sizeof(mib) / sizeof(mib[0]), &info, &length, NULL, 0);
    } while (status < 0 && errno == EINTR);
    if ((status == 0 && length == 0) || (status < 0 && errno == ESRCH)) {
        int written = snprintf(output, capacity, "{\"absent\":true}");
        return written < 0 || (size_t)written >= capacity ? EOVERFLOW : 0;
    }
    if (status != 0) return errno;
    if (length != sizeof(info)) return EIO;

#if defined(__FreeBSD__)
    int found = info.ki_pid, parent = info.ki_ppid, dead = info.ki_stat == SZOMB;
    unsigned uid = info.ki_uid, real = info.ki_ruid, saved = info.ki_svuid;
    uintmax_t seconds = info.ki_start.tv_sec, micros = info.ki_start.tv_usec;
#else
    int found = info.p_pid, parent = info.p_ppid;
    unsigned uid = info.p_uid, real = info.p_ruid, saved = info.p_svuid;
    uintmax_t seconds = info.p_ustart_sec, micros = info.p_ustart_usec;
#if defined(__NetBSD__)
    int dead = info.p_stat == LSZOMB;
#else
    int dead = info.p_stat == SZOMB || info.p_stat == SDEAD;
#endif
    if (!dead && !info.p_uvalid) return EAGAIN;
#endif
    if (found != pid) return ESTALE;
    if (dead) {
        int written = snprintf(output, capacity, "{\"absent\":true}");
        return written < 0 || (size_t)written >= capacity ? EOVERFLOW : 0;
    }
    if (seconds == 0 || micros >= 1000000) return EIO;
    int written = snprintf(output, capacity,
        "{\"pid\":%d,\"ppid\":%d,\"uid\":%u,\"ruid\":%u,\"svuid\":%u,\"birth_sec\":%ju,\"birth_usec\":%ju,\"zombie\":false}",
        found, parent, uid, real, saved, seconds, micros);
    return written < 0 || (size_t)written >= capacity ? EOVERFLOW : 0;
}
#endif
