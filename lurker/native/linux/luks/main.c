/* SPDX-License-Identifier: GPL-3.0-only */
/* Foreground, one file per process. The single fuse_loop serializes all
 * transformations (including both edges of a partial read/modify/write). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define FUSE_USE_VERSION 31
#include <fuse.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/fsuid.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "storage.h"

enum { MAX_SECRET = 8 * 1024 * 1024, MAX_IO = 128 * 1024, MAX_UNIT = 4096 };

struct volume {
    struct storage *storage;
    int fd;
    off_t source_size;
    uint64_t size;
    uint32_t unit;
    uid_t owner;
    bool readonly, initialized;
    int failure;
};

static bool decimal(const char *value, uint64_t *out)
{
    if (!*value || value[strspn(value, "0123456789")])
        return false;
    errno = 0;
    *out = strtoull(value, NULL, 10);
    return !errno;
}

static bool same(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

/* The caller canonicalizes aliases. Never follow a replacement symlink, or
 * open an unverified device even if the pathname changes during startup. */
static int pin(const char *path)
{
    struct open_how how = {
        .flags = O_PATH | O_CLOEXEC,
        .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    if (path[0] != '/' || strstr(path, "/../") || strstr(path, "/./") ||
        strstr(path, "//") || !strcmp(strrchr(path, '/'), "/..") ||
        !strcmp(strrchr(path, '/'), "/."))
        return -1;
    return syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
}

static bool still_named(int fd, const char *path)
{
    struct stat a, b;
    int other = pin(path);
    if (other < 0)
        return false;
    bool ok = !fstat(fd, &a) && !fstat(other, &b) && same(&a, &b);
    close(other);
    return ok;
}

static int lock_source(const char *path, uint64_t dev, uint64_t ino, bool readonly)
{
    struct stat before, after;
    int ref = pin(path);
    if (ref < 0)
        return -1;
    int fd = -1;
    if (!fstat(ref, &before) && S_ISREG(before.st_mode) &&
        before.st_dev == dev && before.st_ino == ino) {
        char name[64];
        snprintf(name, sizeof(name), "/proc/self/fd/%d", ref);
        fd = open(name, (readonly ? O_RDONLY : O_RDWR) | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0 && (flock(fd, LOCK_EX | LOCK_NB) || fstat(fd, &after) ||
                        !same(&before, &after) || !still_named(fd, path))) {
            close(fd);
            fd = -1;
        }
    }
    close(ref);
    return fd;
}

static bool loop_safe(int dir, const char *name, const struct stat *source)
{
    char path[PATH_MAX + 2];
    if (strncmp(name, "loop", 4) || !name[4] ||
        name[4 + strspn(name + 4, "0123456789")])
        return true;
    snprintf(path, sizeof(path), "%s/loop/backing_file", name);
    int fd = openat(dir, path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return errno == ENOENT; /* unassociated loop */
    ssize_t n = read(fd, path, sizeof(path));
    close(fd);
    if (n <= 1 || n >= (ssize_t)sizeof(path) || path[0] != '/' ||
        path[n - 1] != '\n' || memchr(path, 0, n) || memchr(path, '\n', n - 1))
        return false;
    path[n - 1] = 0;
    if (n >= 11 && !strcmp(path + n - 11, " (deleted)"))
        return false;
    struct stat other;
    int ref = pin(path);
    if (ref < 0)
        return false;
    bool ok = !fstat(ref, &other) && !same(source, &other);
    close(ref);
    return ok;
}

/* A native opener can have completed between core preflight and flock. */
static bool unattached(int fd, const struct stat *source, const char *block_dir)
{
    /* A loop retains an open file. A brief write lease excludes all aliases.
     * Use ignored SIGURG for racing opens. Keep flock through close. */
    if (!fcntl(fd, F_SETSIG, SIGURG) && !fcntl(fd, F_SETLEASE, F_WRLCK))
        return !fcntl(fd, F_SETLEASE, F_UNLCK);

    DIR *dir = opendir(block_dir);
    if (!dir)
        return false;
    struct statfs fs;
    bool ok = !fstatfs(dirfd(dir), &fs) && fs.f_type == SYSFS_MAGIC;
    while (ok) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            ok = !errno;
            break;
        }
        ok = loop_safe(dirfd(dir), entry->d_name, source);
    }
    closedir(dir);
    return ok;
}

static bool private_dir(int fd)
{
    struct stat st;
    return !fstat(fd, &st) && S_ISDIR(st.st_mode) && st.st_uid == getuid() &&
           (st.st_mode & 07777) == 0700;
}

static bool empty(int fd)
{
    int leaf = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (leaf < 0)
        return false;
    DIR *dir = fdopendir(leaf);
    if (!dir) {
        close(leaf);
        return false;
    }
    bool ok = false;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            ok = !errno;
            break;
        }
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, ".."))
            break;
    }
    closedir(dir);
    return ok;
}

struct notice {
    const char *pending, *name, *text;
    int fd;
};

static bool prepare_notice(int parent, struct notice *n)
{
    struct stat st;
    if (!fstatat(parent, n->name, &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT)
        return false;
    n->fd = openat(parent, n->pending, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC |
                                      O_NOFOLLOW, 0600);
    return n->fd >= 0;
}

static bool notice_matches(int parent, const char *name, const struct stat *written)
{
    struct stat current;
    return !fstatat(parent, name, &current, AT_SYMLINK_NOFOLLOW) &&
           same(written, &current) && current.st_nlink == 1 &&
           current.st_mode == (S_IFREG | 0600) && current.st_uid == getuid() &&
           current.st_size == written->st_size;
}

/* Close the actual written descriptor before making a receipt visible. */
static bool publish(int parent, struct notice *n)
{
    struct stat written;
    size_t len = strlen(n->text);
    bool ok = private_dir(parent) && write(n->fd, n->text, len) == (ssize_t)len &&
              !fsync(n->fd) && !fstat(n->fd, &written) && written.st_size == (off_t)len;
    if (close(n->fd) || !ok || !notice_matches(parent, n->pending, &written) ||
        renameat2(parent, n->pending, parent, n->name, RENAME_NOREPLACE))
        return false;
    if (!fsync(parent) && notice_matches(parent, n->name, &written))
        return true;
    if (notice_matches(parent, n->name, &written))
        unlinkat(parent, n->name, 0);
    return false;
}

static bool geometry(struct volume *v)
{
    v->size = storage_size(v->storage);
    v->unit = storage_unit(v->storage);
    return (v->unit == 512 || v->unit == MAX_UNIT) && v->size &&
           v->source_size > 0 && v->size < (uint64_t)v->source_size &&
           !(v->size % v->unit);
}

static int check_size(struct volume *v)
{
    struct stat st;
    if (fstat(v->fd, &st) || st.st_size != v->source_size)
        v->failure = -EIO;
    return v->failure;
}

static int sync_volume(struct volume *v)
{
    if (fsync(v->fd))
        v->failure = -EIO;
    return check_size(v);
}

static int transfer(struct volume *v, void *out, const void *in, size_t len, off_t pos)
{
    bool writing = in != NULL;
    if (writing && v->readonly)
        return -EROFS;
    if (pos < 0 || len > INT_MAX)
        return -EINVAL;
    if (check_size(v))
        return v->failure;
    uint64_t off = pos;
    if (!len || (!writing && off >= v->size))
        return 0;
    if (off >= v->size || len > v->size - off) {
        if (writing)
            return -ENOSPC;
        len = v->size - off;
    }
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done, skip = off % v->unit;
        unsigned char *dst = out;
        const unsigned char *src = in;
        int err;
        if (skip || chunk < v->unit) {
            unsigned char block[MAX_UNIT];
            if (chunk > v->unit - skip)
                chunk = v->unit - skip;
            err = storage_read(v->storage, off - skip, block, v->unit);
            if (!err && writing) {
                memcpy(block + skip, src + done, chunk);
                err = storage_write(v->storage, off - skip, block, v->unit);
            } else if (!err) {
                memcpy(dst + done, block + skip, chunk);
            }
            explicit_bzero(block, v->unit);
        } else {
            if (chunk > MAX_IO)
                chunk = MAX_IO;
            chunk -= chunk % v->unit;
            err = writing ? storage_write(v->storage, off, src + done, chunk) :
                            storage_read(v->storage, off, dst + done, chunk);
        }
        if (err) {
            v->failure = err == -ENOSPC ? -ENOSPC : -EIO;
            return v->failure;
        }
        off += chunk;
        done += chunk;
    }
    return (int)done;
}

/* No allow_other, no per-open cache, no writeback and no mutable namespace. */
static struct volume *request(void)
{
    struct fuse_context *ctx = fuse_get_context();
    struct volume *v = ctx->private_data;
    return ctx->uid == v->owner ? v : NULL;
}

static void *volume_init(struct fuse_conn_info *conn, struct fuse_config *cfg)
{
    struct volume *v = fuse_get_context()->private_data;
    conn->want &= ~(FUSE_CAP_WRITEBACK_CACHE | FUSE_CAP_ASYNC_DIO | FUSE_CAP_SPLICE_READ);
    cfg->direct_io = 1;
    cfg->attr_timeout = 0;
    cfg->entry_timeout = 0;
    v->initialized = true;
    return v;
}

static int attributes(const char *path, struct stat *st, struct fuse_file_info *fi)
{
    (void)fi;
    struct volume *v = request();
    if (!v)
        return -EACCES;
    *st = (struct stat){ .st_uid = v->owner, .st_gid = getgid(), .st_blksize = v->unit };
    if (!strcmp(path, "/")) {
        st->st_mode = S_IFDIR | 0700;
        st->st_nlink = 2;
    } else if (!strcmp(path, "/volume")) {
        st->st_mode = S_IFREG | (v->readonly ? 0400 : 0600);
        st->st_nlink = 1;
        st->st_size = v->size;
        st->st_blocks = v->size / 512;
    } else {
        return -ENOENT;
    }
    return 0;
}

static int listing(const char *path, void *buf, fuse_fill_dir_t add, off_t pos,
                   struct fuse_file_info *fi, enum fuse_readdir_flags flags)
{
    (void)pos;
    (void)fi;
    (void)flags;
    if (!request())
        return -EACCES;
    if (strcmp(path, "/"))
        return -ENOENT;
    if (!add(buf, ".", NULL, 0, 0) && !add(buf, "..", NULL, 0, 0))
        add(buf, "volume", NULL, 0, 0);
    return 0;
}

static int open_volume(const char *path, struct fuse_file_info *fi)
{
    struct volume *v = request();
    if (!v)
        return -EACCES;
    if (strcmp(path, "/volume"))
        return -ENOENT;
    if (fi->flags & (O_APPEND | O_TRUNC | O_CREAT))
        return -EPERM;
    if (v->readonly && (fi->flags & O_ACCMODE) != O_RDONLY)
        return -EROFS;
    fi->direct_io = 1;
    return check_size(v);
}

static int read_volume(const char *path, char *buf, size_t len, off_t pos,
                       struct fuse_file_info *fi)
{
    (void)path;
    (void)fi;
    struct volume *v = request();
    return v ? transfer(v, buf, NULL, len, pos) : -EACCES;
}

static int write_volume(const char *path, const char *buf, size_t len, off_t pos,
                        struct fuse_file_info *fi)
{
    (void)path;
    (void)fi;
    struct volume *v = request();
    return v ? transfer(v, NULL, buf, len, pos) : -EACCES;
}

static int flush_volume(const char *path, struct fuse_file_info *fi)
{
    (void)path;
    (void)fi;
    struct volume *v = request();
    return v ? sync_volume(v) : -EACCES;
}

static int barrier(const char *path, int datasync, struct fuse_file_info *fi)
{
    (void)datasync;
    return flush_volume(path, fi);
}

static const struct fuse_operations operations = {
    .init = volume_init, .getattr = attributes, .readdir = listing, .open = open_volume,
    .read = read_volume, .write = write_volume, .flush = flush_volume, .fsync = barrier,
};

/* O_PATH avoids a GETATTR request to our own, not-yet-running daemon. */
static bool mount_flags(char *flags, bool readonly)
{
    bool nosuid = false, nodev = false, noexec = false, access = false;
    for (char *opt; (opt = strsep(&flags, ","));) {
        nosuid |= !strcmp(opt, "nosuid");
        nodev |= !strcmp(opt, "nodev");
        noexec |= !strcmp(opt, "noexec");
        access |= !strcmp(opt, readonly ? "ro" : "rw");
    }
    return nosuid && nodev && noexec && access;
}

static bool private_fuse(char *options)
{
    char owner[40];
    snprintf(owner, sizeof(owner), "user_id=%u", getuid());
    bool matched = false;
    for (char *opt; (opt = strsep(&options, ",\n"));) {
        if (!strcmp(opt, "allow_other") || !strcmp(opt, "allow_root"))
            return false;
        matched |= !strcmp(opt, owner);
    }
    return matched;
}

static unsigned long verified_mount(const char *path, bool readonly)
{
    int fd = pin(path);
    if (fd < 0)
        return false;
    char info[64], *line = NULL;
    size_t cap = 0;
    snprintf(info, sizeof(info), "/proc/self/fdinfo/%d", fd);
    FILE *fp = fopen(info, "re");
    unsigned long id = 0;
    if (fp) {
        while (getline(&line, &cap, fp) >= 0)
            if (sscanf(line, "mnt_id: %lu", &id) == 1)
                break;
        fclose(fp);
    }
    close(fd);
    bool ok = false;
    fp = fopen("/proc/self/mountinfo", "re");
    if (fp) {
        while (id && getline(&line, &cap, fp) >= 0) {
            unsigned long found;
            char flags[256];
            if (sscanf(line, "%lu %*s %*s / %*s %255s", &found, flags) != 2 ||
                found != id)
                continue;
            const char expected[] = " - fuse.lurker-luks lurker-luks ";
            char *type = strstr(line, expected);
            ok = type && private_fuse(type + sizeof(expected) - 1) &&
                 mount_flags(flags, readonly);
            break;
        }
        fclose(fp);
    }
    free(line);
    return ok ? id : 0;
}

static struct fuse *new_volume(struct volume *v)
{
    char *av[] = { "lurker-luks", "-o",
        "subtype=lurker-luks,fsname=lurker-luks,default_permissions,nosuid,nodev,noexec",
        "-o", v->readonly ? "ro" : "rw", NULL };
    struct fuse_args args = FUSE_ARGS_INIT(5, av);
    struct fuse *f = fuse_new(&args, &operations, sizeof(operations), v);
    fuse_opt_free_args(&args);
    return f;
}

static bool login_user(void)
{
    uid_t uid, euid, suid;
    gid_t gid, egid, sgid;
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3] = {0};
    if (getresuid(&uid, &euid, &suid) || getresgid(&gid, &egid, &sgid) ||
        !uid || !gid || uid != euid || uid != suid || gid != egid || gid != sgid ||
        (uid_t)setfsuid((uid_t)-1) != uid || (gid_t)setfsgid((gid_t)-1) != gid ||
        syscall(SYS_capget, &header, caps))
        return false;
    for (size_t i = 0; i < _LINUX_CAPABILITY_U32S_3; ++i)
        if (caps[i].permitted || caps[i].inheritable || caps[i].effective)
            return false; /* Ambient bits require permitted and inheritable bits. */
    return true;
}

/* Keep all input and diagnostics out of the privileged system mount helper.
 * Do not pass inherited user descriptors or a user-selected helper path. */
static int isolate(int *diagnostic)
{
    struct stat st;
    struct rlimit limit;
    if (!login_user() || syscall(SYS_close_range, 3u, UINT_MAX, 0) ||
        fstat(STDIN_FILENO, &st) || !S_ISFIFO(st.st_mode) ||
        setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}) ||
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) || prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) ||
        getrlimit(RLIMIT_MEMLOCK, &limit) || limit.rlim_cur < MAX_UNIT ||
        clearenv() || setenv("PATH", "/usr/bin:/bin", 1))
        return -1;
    int input = fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
    int logfd = fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 3);
    int nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (input < 0 || logfd < 0 || nullfd < 3 || dup2(nullfd, 0) < 0 ||
        dup2(nullfd, 1) < 0 || dup2(nullfd, 2) < 0)
        return -1;
    close(nullfd);
    *diagnostic = logfd;
    umask(0077);
    return input;
}

/* ABI 3 covers truncate. All normal I/O is descriptor-based. The two
 * prepared status files need only same-directory rename and removal. */
static bool restrict_files(int parent)
{
    int abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 3)
        return false;
    struct landlock_ruleset_attr rules = {
        .handled_access_fs = (LANDLOCK_ACCESS_FS_TRUNCATE << 1) - 1,
    };
#ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    if (abi >= 5)
        rules.handled_access_fs |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
#endif
    int fd = syscall(SYS_landlock_create_ruleset, &rules, sizeof(rules), 0);
    if (fd < 0)
        return false;
    struct landlock_path_beneath_attr status = {
        .parent_fd = parent,
        .allowed_access = LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_REMOVE_FILE,
    };
    bool ok = !syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &status, 0) &&
              !syscall(SYS_landlock_restrict_self, fd, 0);
    close(fd);
    return ok;
}

#define PERMIT(name) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##name, 0, 1), \
                     BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

/* Linux product target x86-64. During unlock, permit creation of the
 * upstream sealed metadata snapshot and KDF threads. No networking,
 * Unix-domain IPC, process creation, exec, keyring or new device access. */
static bool confine(bool unlocking)
{
    struct sock_filter filters[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        PERMIT(read), PERMIT(write), PERMIT(readv), PERMIT(writev), PERMIT(close),
        PERMIT(pread64), PERMIT(pwrite64), PERMIT(lseek), PERMIT(fsync), PERMIT(fdatasync),
        PERMIT(fstat), PERMIT(newfstatat), PERMIT(statx), PERMIT(openat2), PERMIT(getuid),
        PERMIT(geteuid), PERMIT(getgid), PERMIT(getegid), PERMIT(getpid), PERMIT(gettid),
        PERMIT(mmap), PERMIT(munmap), PERMIT(mremap), PERMIT(brk), PERMIT(mprotect),
        PERMIT(madvise), PERMIT(mlock), PERMIT(munlock), PERMIT(clock_gettime),
        PERMIT(getrandom), PERMIT(futex), PERMIT(rt_sigreturn), PERMIT(rt_sigprocmask),
        PERMIT(poll), PERMIT(ppoll), PERMIT(restart_syscall), PERMIT(sched_yield),
        PERMIT(renameat2), PERMIT(unlinkat), PERMIT(exit_group), PERMIT(exit),
        BPF_STMT(BPF_JMP | BPF_JA, unlocking ? 1 : 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        PERMIT(openat), PERMIT(memfd_create), PERMIT(fcntl), PERMIT(flock),
        PERMIT(ftruncate), PERMIT(fstatfs), PERMIT(readlink), PERMIT(readlinkat),
        PERMIT(sysinfo), PERMIT(getrusage), PERMIT(gettimeofday), PERMIT(prlimit64),
        PERMIT(getcpu), PERMIT(sched_getaffinity), PERMIT(sched_getparam),
        PERMIT(sched_getscheduler), PERMIT(arch_prctl), PERMIT(set_robust_list),
        PERMIT(rt_sigaction), PERMIT(rseq), PERMIT(seccomp),
        /* clone3 arguments are indirect. Request libc's clone fallback so
         * the filter can enforce CLONE_THREAD on the actual flags. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_THREAD, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    };
    struct sock_fprog program = {
        .len = sizeof(filters) / sizeof(filters[0]), .filter = filters,
    };
    return !syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program);
}
#undef PERMIT

static int unlock(struct volume *v, int input, int version)
{
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start))
        return -EIO;
    int result = -ENOMEM;
    unsigned char *secret = mmap(NULL, MAX_SECRET, PROT_READ | PROT_WRITE,
                                 MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (secret == MAP_FAILED)
        return result;
    size_t len = 0, locked = 0;
    if (madvise(secret, MAX_SECRET, MADV_DONTDUMP) ||
        madvise(secret, MAX_SECRET, MADV_DONTFORK))
        goto done;
    for (;;) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec - start.tv_sec >= 30) {
            result = -ETIMEDOUT;
            goto done;
        }
        struct pollfd poll_input = { .fd = input, .events = POLLIN };
        int rc = poll(&poll_input, 1, 1000);
        if (rc < 0 && errno != EINTR) {
            result = -EIO;
            goto done;
        }
        if (rc <= 0)
            continue;
        if (poll_input.revents == POLLHUP)
            break;
        if (len == locked && locked < MAX_SECRET) {
            if (mlock(secret + locked, MAX_UNIT))
                goto done;
            locked += MAX_UNIT;
        }
        /* Reject an extra byte without reading it into an unlocked buffer. */
        ssize_t n = len == MAX_SECRET ? read(input, secret, 1) :
                                       read(input, secret + len, locked - len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 || (n && len == MAX_SECRET)) {
            result = -EINVAL;
            goto done;
        }
        if (!n)
            break;
        len += n;
    }
    if (!close(input) && len)
        result = storage_open(&v->storage, v->fd, version, secret, len);
    else
        result = -EINVAL;
done:
    explicit_bzero(secret, locked);
    if (munmap(secret, MAX_SECRET))
        return -ENOMEM;
    return result;
}

static bool finish(struct volume *v)
{
    bool ok = !sync_volume(v);
    storage_close(v->storage);
    return !close(v->fd) && ok;
}

static const char *serve(char **args, int *diagnostic)
{
    int version = !strcmp(args[2], "luks1") ? 1 : !strcmp(args[2], "luks2") ? 2 : 0;
    const char *source = args[3], *path = args[6];
    struct volume v = { .owner = getuid(), .readonly = !strcmp(args[7], "ro") };
    uint64_t dev, ino;
    if (!version || !decimal(args[4], &dev) || !decimal(args[5], &ino) ||
        (!v.readonly && strcmp(args[7], "rw")) || strlen(path) >= PATH_MAX)
        return "invalid request";
    int input = isolate(diagnostic);
    if (input < 0)
        return "login identity or required process protection unavailable";

    char parent_path[PATH_MAX];
    strcpy(parent_path, path);
    char *leaf = strrchr(parent_path, '/');
    if (!leaf || !leaf[1])
        return "invalid raw location";
    *leaf = 0;
    int raw = pin(path), base = pin(parent_path);
    if (!private_dir(raw) || !private_dir(base) || !empty(raw))
        return "raw location is not private and empty";
    int parent = openat(base, ".", O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    close(base);
    char mount_text[32];
    struct notice mounted = { ".crypto-mount.tmp", "crypto-mount", mount_text, -1 };
    struct notice ready = { ".crypto-ready.tmp", "crypto-ready", "ready\n", -1 };
    struct notice stopped = { ".crypto-stopped.tmp", "crypto-stopped", "clean\n", -1 };
    if (parent < 0 || !prepare_notice(parent, &mounted) ||
        !prepare_notice(parent, &ready) || !prepare_notice(parent, &stopped))
        return "invalid or reused session";

    v.fd = lock_source(source, dev, ino, v.readonly);
    struct stat st;
    if (v.fd < 0 || fstat(v.fd, &st) || st.st_size <= 0 ||
        !unattached(v.fd, &st, "/sys/class/block"))
        return "source unavailable, changed or in use";
    v.source_size = st.st_size;
    if (!still_named(raw, path) || !still_named(parent, parent_path) || !empty(raw))
        return "raw location changed";

    /* Only this call can launch the system mount helper. No credential byte
     * has been read yet. The core owns verified, non-lazy unmount, including
     * after startup failure. Never issue a pathname-based detach here. */
    struct fuse *f = new_volume(&v);
    if (!f)
        return "private FUSE mount failed";
    if (fuse_mount(f, path)) {
        fuse_destroy(f);
        return "private FUSE mount failed";
    }
    const char *error = "private mount or worker confinement unavailable";
    /* Bind even an unsuccessful unlock to this precise private mount. The
     * parent verifies the receipt before writing to the credential pipe. */
    unsigned long id = verified_mount(path, v.readonly);
    if (!id || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        snprintf(mount_text, sizeof(mount_text), "%lu\n", id) <= 0 ||
        !publish(parent, &mounted))
        goto done;
    error = "required crypto policy or protected memory unavailable";
    if (storage_prepare() || !login_user() || prctl(PR_GET_DUMPABLE, 0, 0, 0, 0))
        goto done;
    error = "required filesystem or syscall restrictions unavailable";
    if (!restrict_files(parent) || !confine(true))
        goto done;
    error = "source identity changed";
    if (!still_named(v.fd, source) || check_size(&v))
        goto done;
    int rc = unlock(&v, input, version);
    error = rc == -ENOMEM ? "required protected memory unavailable" : "unlock refused";
    if (rc)
        goto done;
    error = "invalid storage or session identity";
    if (!geometry(&v) || !still_named(v.fd, source) || check_size(&v) ||
        !still_named(parent, parent_path) || !confine(false) || !publish(parent, &ready))
        goto done;
    error = "unclean crypto shutdown";
    if (fuse_loop(f) == 0 && v.initialized && still_named(raw, path) &&
        still_named(parent, parent_path))
        error = NULL;
done:
    fuse_destroy(f);
    if (v.storage && !finish(&v))
        return "backing I/O or final close failed";
    if (!error && !publish(parent, &stopped))
        return "shutdown acknowledgement failed";
    return error;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--lurker-userspace-version") && login_user())
        return puts("lurker-luks-2") == EOF || fflush(stdout) != 0;
    int diagnostic = STDERR_FILENO;
    const char *error = argc == 8 && !strcmp(argv[1], "--serve") ?
                        serve(argv, &diagnostic) : "invalid request or caller";
    if (error)
        dprintf(diagnostic, "lurker-luks: %s\n", error);
    return error ? EXIT_FAILURE : EXIT_SUCCESS;
}
