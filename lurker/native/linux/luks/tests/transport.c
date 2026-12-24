/* SPDX-License-Identifier: GPL-3.0-only */
/* Exercise the transport without mounting, probing devices, or implementing
 * crypto. The stand-in checks the storage.h contract on every request. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifdef NDEBUG
#error "transport controls require assertions"
#endif
#include "../../../shared/test-scratch.h"
#include <assert.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int fault_fd = -1;
static int close_fault = -1;
static int sync_fd(int fd)
{
    return fd == fault_fd ? -1 : fsync(fd);
}

static int close_fd(int fd)
{
    int rc = close(fd);
    return fd == close_fault ? -1 : rc;
}

#define fuse_get_context fixture_context
#define close(fd) close_fd(fd)
#define fsync(fd) sync_fd(fd)
#define main provider_main
#include "../main.c"
#undef main
#undef fsync
#undef close
#undef fuse_get_context

static struct fuse_context context;
struct fuse_context *fixture_context(void) { return &context; }

struct storage {
    uint32_t unit;
    int fail_read, fail_write;
    size_t reads, writes;
    unsigned char bytes[2 * MAX_IO + MAX_UNIT];
};

static struct storage data;
static size_t secret_len;
static int opened, closed;

int storage_prepare(void) { return 0; }

int storage_open(struct storage **out, int fd, int version, const void *secret, size_t len)
{
    assert(fd >= 0 && version == 2 && len == secret_len && len);
    const unsigned char *p = secret;
    for (size_t i = 0; i < len; ++i)
        assert(p[i] == (unsigned char)i);
    ++opened;
    *out = &data;
    return 0;
}

void storage_close(struct storage *s)
{
    assert(s == &data);
    ++closed;
}

uint64_t storage_size(const struct storage *s) { return sizeof(s->bytes); }
uint32_t storage_unit(const struct storage *s) { return s->unit; }

static void aligned(const struct storage *s, uint64_t pos, size_t len)
{
    assert(s == &data && pos % s->unit == 0 && len % s->unit == 0);
    assert(len && len <= MAX_IO && pos <= sizeof(s->bytes) - len);
}

int storage_read(struct storage *s, uint64_t pos, void *buf, size_t len)
{
    aligned(s, pos, len);
    ++s->reads;
    if (s->fail_read)
        return -EIO;
    memcpy(buf, s->bytes + pos, len);
    return 0;
}

int storage_write(struct storage *s, uint64_t pos, const void *buf, size_t len)
{
    aligned(s, pos, len);
    ++s->writes;
    if (s->fail_write)
        return -ENOSPC;
    memcpy(s->bytes + pos, buf, len);
    return 0;
}

static struct volume image(int fd, uint32_t unit)
{
    struct volume v = { .storage = &data, .fd = fd, .source_size = sizeof(data.bytes) + 8192 };
    assert(!ftruncate(fd, v.source_size));
    data = (struct storage){ .unit = unit };
    assert(geometry(&v));
    return v;
}

static void boundaries(int fd, uint32_t unit)
{
    struct volume v = image(fd, unit);
    static unsigned char in[sizeof(data.bytes)], out[sizeof(data.bytes)];
    memset(data.bytes, 0xf3, sizeof(data.bytes));
    for (size_t i = 0; i < sizeof(in); ++i)
        in[i] = (unsigned char)(i * 3);
    assert(transfer(&v, NULL, in, unit, 0) == (int)unit);
    assert(data.reads == 0 && data.writes == 1);
    assert(transfer(&v, NULL, in, 6, unit - 3) == 6);
    assert(data.reads == 2 && data.writes == 3);
    assert(!memcmp(data.bytes + unit - 3, in, 6));
    assert(data.bytes[unit - 4] == in[unit - 4] && data.bytes[unit + 3] == 0xf3);
    assert(transfer(&v, out, NULL, 6, unit - 3) == 6 && !memcmp(in, out, 6));
    const int n = sizeof(in) - 2;
    assert(transfer(&v, NULL, in, n, 1) == n);
    assert(transfer(&v, out, NULL, n, 1) == n && !memcmp(in, out, n));
    assert(data.bytes[0] == 0 && data.bytes[v.size - 1] == 0xf3);
    assert(transfer(&v, out, NULL, 8, v.size - 1) == 1 && out[0] == 0xf3);
    assert(transfer(&v, out, NULL, 1, v.size) == 0);
    assert(transfer(&v, out, NULL, 1, INT64_MAX) == 0);
    assert(transfer(&v, NULL, in, 2, v.size - 1) == -ENOSPC);
    assert(transfer(&v, NULL, in, 2, INT64_MAX) == -ENOSPC);
    assert(transfer(&v, NULL, in, 1, -1) == -EINVAL);
    assert(transfer(&v, out, NULL, SIZE_MAX, 1) == -EINVAL);
    assert(transfer(&v, NULL, in, 0, 0) == 0);
    v.readonly = true;
    assert(transfer(&v, NULL, in, 1, 0) == -EROFS);
    assert(!sync_volume(&v));
    assert(!operations.truncate && !operations.fallocate && !operations.copy_file_range);
    data.unit = 1024;
    assert(!geometry(&v));
    data.unit = unit;
    v.source_size = v.size;
    assert(!geometry(&v));
}

static void faults(int fd)
{
    char buf[8] = {0};
    struct volume v = image(fd, 4096);
    data.fail_read = 1;
    assert(transfer(&v, NULL, buf, 8, 1) == -EIO && !data.writes);
    data.fail_read = 0;
    assert(transfer(&v, buf, NULL, 8, 1) == -EIO && sync_volume(&v) == -EIO);
    v = image(fd, 512);
    data.fail_write = 1;
    assert(transfer(&v, NULL, buf, 8, 1) == -ENOSPC);
    data.fail_write = 0;
    assert(sync_volume(&v) == -ENOSPC);
    v = image(fd, 4096);
    assert(!ftruncate(fd, v.source_size - 1));
    assert(transfer(&v, NULL, buf, 8, 0) == -EIO && !data.writes);
    v = image(dup(fd), 512);
    fault_fd = v.fd;
    assert(sync_volume(&v) == -EIO);
    fault_fd = -1;
    assert(!finish(&v) && closed == 1 && fcntl(v.fd, F_GETFD) == -1);
    v = image(dup(fd), 512);
    assert(finish(&v) && closed == 2);
    v = image(dup(fd), 512);
    close_fault = v.fd;
    assert(!finish(&v) && closed == 3);
    close_fault = -1;
}

static void callbacks(int fd)
{
    struct volume v = image(fd, 4096);
    v.owner = getuid();
    struct stat st;
    struct fuse_file_info fi = { .flags = O_RDWR };
    struct fuse_conn_info conn = { .want = FUSE_CAP_WRITEBACK_CACHE | FUSE_CAP_ASYNC_DIO };
    struct fuse_config cfg = {0};
    context.private_data = &v;
    context.uid = v.owner;
    struct fuse *f = new_volume(&v);
    assert(f);
    assert(operations.init(&conn, &cfg) == &v && !conn.want && cfg.direct_io);
    assert(!operations.getattr("/", &st, NULL) && st.st_mode == (S_IFDIR | 0700));
    assert(operations.getattr("/hidden", &st, NULL) == -ENOENT);
    assert(!operations.getattr("/volume", &st, NULL) && st.st_mode == (S_IFREG | 0600));
    assert((uint64_t)st.st_size == v.size && st.st_uid == v.owner);
    assert(!operations.open("/volume", &fi) && fi.direct_io);
    fi.flags = O_TRUNC | O_RDWR;
    assert(operations.open("/volume", &fi) == -EPERM);
    fi.flags = O_RDWR;
    assert(operations.write("/volume", "OK", 2, 4095, &fi) == 2);
    assert(!operations.fsync("/volume", 1, &fi));
    char buf[2];
    assert(operations.read("/volume", buf, 2, 4095, &fi) == 2 && !memcmp(buf, "OK", 2));
    ++context.uid;
    assert(operations.getattr("/volume", &st, NULL) == -EACCES);
    assert(operations.open("/volume", &fi) == -EACCES);
    assert(operations.read("/volume", buf, 1, 0, &fi) == -EACCES);
    assert(operations.write("/volume", buf, 1, 0, &fi) == -EACCES);
    --context.uid;
    fault_fd = fd;
    assert(operations.flush("/volume", &fi) == -EIO);
    fault_fd = -1;
    assert(operations.fsync("/volume", 0, &fi) == -EIO);
    fuse_destroy(f);
    v.readonly = true;
    f = new_volume(&v);
    assert(f);
    assert(!operations.getattr("/volume", &st, NULL) && st.st_mode == (S_IFREG | 0400));
    assert(operations.open("/volume", &fi) == -EROFS);
    assert(operations.write("/volume", buf, 1, 0, &fi) == -EROFS);
    fuse_destroy(f);
    context.private_data = NULL;
}

static void aliases(const char *base, int fd)
{
    char file[PATH_MAX], linkpath[PATH_MAX], symlink_path[PATH_MAX];
    struct stat st;
    assert(!fstat(fd, &st));
    snprintf(file, sizeof(file), "%s/image", base);
    snprintf(linkpath, sizeof(linkpath), "%s/link", base);
    snprintf(symlink_path, sizeof(symlink_path), "%s/symlink", base);
    assert(!link(file, linkpath) && !symlink(file, symlink_path));
    assert(lock_source(symlink_path, st.st_dev, st.st_ino, false) < 0);
    assert(lock_source(file, st.st_dev, st.st_ino + 1, false) < 0);
    int lock = lock_source(file, st.st_dev, st.st_ino, false);
    assert(lock >= 0 && lock_source(linkpath, st.st_dev, st.st_ino, true) < 0);
    /* The fixture's original fd is still open, so unavailable loop
     * information must prevent an ambiguous open. */
    assert(!unattached(lock, &st, "missing-sysfs"));
    assert(!rename("image", "renamed") && !still_named(lock, file));
    assert(!rename("renamed", "image") && still_named(lock, file));
    assert(!close(lock));
    lock = lock_source(linkpath, st.st_dev, st.st_ino, true);
    assert(lock >= 0 && (fcntl(lock, F_GETFL) & O_ACCMODE) == O_RDONLY);
    assert(!close(lock));
    assert(!mkdir("loop1", 0700) && !mkdir("loop1/loop", 0700));
    assert(loop_safe(AT_FDCWD, "loop1", &st));
    int backing = open("loop1/loop/backing_file", O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(backing >= 0 && dprintf(backing, "%s\n", linkpath) > 0);
    assert(!loop_safe(AT_FDCWD, "loop1", &st));
    assert(!unlink(linkpath) && !loop_safe(AT_FDCWD, "loop1", &st));
    assert(!ftruncate(backing, 0) && !lseek(backing, 0, SEEK_SET));
    assert(dprintf(backing, "%s (deleted)\n", file) > 0);
    assert(!loop_safe(AT_FDCWD, "loop1", &st));
    assert(!close(backing) && !unlink("loop1/loop/backing_file"));
    assert(!rmdir("loop1/loop") && !rmdir("loop1") && !unlink(symlink_path));
}

static void notices(int parent)
{
    struct notice n = { "pending", "complete", "clean\n", -1 };
    assert(prepare_notice(parent, &n));
    assert(!rename("pending", "original") && !symlink("original", "pending"));
    assert(!publish(parent, &n) && access("complete", F_OK));
    assert(!unlink("pending") && !unlink("original"));
    assert(prepare_notice(parent, &n));
    fault_fd = parent;
    assert(!publish(parent, &n) && access("complete", F_OK));
    fault_fd = -1;
    assert(prepare_notice(parent, &n) && publish(parent, &n));
    assert(!prepare_notice(parent, &n));
    assert(!unlink("complete"));
}

static void child_ok(pid_t pid)
{
    int status;
    assert(pid > 0 && waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void input_controls(int fd)
{
    struct volume v = image(fd, 512);
    int pipefd[2];
    assert(!pipe(pipefd));
    assert(!close(pipefd[1]));
    assert(unlock(&v, pipefd[0], 2) == -EINVAL && !opened);

    /* Refuse oversized binary input before storage_open. On machines with
     * lower lock limits the protection requirement must fail first. */
    int oversized = memfd_create("over-limit", MFD_CLOEXEC);
    assert(oversized >= 0 && !ftruncate(oversized, MAX_SECRET + 1));
    int rc = unlock(&v, oversized, 2);
    assert(!opened && (rc == -EINVAL || rc == -ENOMEM));
    assert(!close(oversized));

    /* The pre-mount caller loses unrelated handles. Only close-on-exec
     * descriptors retain access to the credential and diagnostic pipes. */
    assert(!pipe(pipefd) && write(pipefd[1], "x", 1) == 1);
    pid_t child = fork();
    if (!child) {
        int extra = fcntl(fd, F_DUPFD, 32);
        assert(extra >= 32 && dup2(pipefd[0], STDIN_FILENO) == STDIN_FILENO);
        int diagnostic = -1;
        int input = isolate(&diagnostic);
        assert(input >= 3 && diagnostic >= 3 && input != diagnostic);
        assert(fcntl(extra, F_GETFD) == -1 && errno == EBADF);
        assert(fcntl(input, F_GETFD) == FD_CLOEXEC);
        assert(fcntl(diagnostic, F_GETFD) == FD_CLOEXEC);
        struct rlimit cores;
        assert(!getrlimit(RLIMIT_CORE, &cores) && !cores.rlim_cur && !cores.rlim_max);
        assert(!prctl(PR_GET_DUMPABLE, 0, 0, 0, 0));
        char c;
        assert(read(STDIN_FILENO, &c, 1) == 0);
        assert(!setrlimit(RLIMIT_MEMLOCK, &(struct rlimit){0, 0}));
        assert(unlock(&v, input, 2) == -ENOMEM && !opened);
        assert(read(input, &c, 1) == 1 && c == 'x');
        _exit(0);
    }
    assert(!close(pipefd[0]) && !close(pipefd[1]));
    child_ok(child);
}

static void protected_io(int parent, int fd)
{
    struct notice n = { ".ack", "ack", "clean\n", -1 };
    struct volume v = image(fd, 4096);
    int input[2];
    assert(!pipe(input) && prepare_notice(parent, &n));
    secret_len = 128 * 1024 + 3;
    pid_t child = fork();
    if (!child) {
        close(input[1]);
        assert(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
        assert(restrict_files(parent) && confine(true));
        assert(open("image", O_RDONLY) < 0 && errno == EACCES);
        assert(socket(AF_UNIX, SOCK_STREAM, 0) < 0 && errno == EPERM);
        assert(!unlock(&v, input[0], 2) && opened == 1);
        assert(confine(false));
        assert(socket(AF_INET, SOCK_STREAM, 0) < 0 && errno == EPERM);
        assert(open("image", O_RDONLY) < 0 && errno == EPERM);
        assert(!sync_volume(&v) && publish(parent, &n));
        _exit(0);
    }
    assert(child > 0);
    close(input[0]);
    unsigned char block[4096];
    for (size_t i = 0; i < sizeof(block); ++i)
        block[i] = (unsigned char)i;
    for (size_t at = 0; at < secret_len; at += sizeof(block)) {
        size_t len = secret_len - at;
        if (len > sizeof(block))
            len = sizeof(block);
        assert(write(input[1], block, len) == (ssize_t)len);
    }
    assert(!close(input[1]) && !close(n.fd));
    child_ok(child);
    char ack[8] = {0};
    int receipt = open("ack", O_RDONLY);
    struct stat st;
    assert(receipt >= 0 && !fstat(receipt, &st) && st.st_mode == (S_IFREG | 0600));
    assert(read(receipt, ack, sizeof(ack)) == 6 && !strcmp(ack, "clean\n"));
    assert(!close(receipt) && !unlink("ack"));
}

int main(void)
{
    uint64_t value;
    assert(decimal("18446744073709551615", &value) && value == UINT64_MAX);
    assert(!decimal("18446744073709551616", &value) && !decimal("-1", &value));
    assert(!decimal(" 1", &value) && !decimal("1x", &value) && !decimal("", &value));
    assert(mount_flags((char[]){"rw,nosuid,nodev,noexec,relatime"}, false));
    assert(!mount_flags((char[]){"rw,nosuid,nodev,noexec"}, true));
    assert(!mount_flags((char[]){"ro,nosuid,nodev"}, true));
    char opts[160];
    snprintf(opts, sizeof(opts), "rw,user_id=%u,default_permissions\n", getuid());
    assert(private_fuse(opts));
    snprintf(opts, sizeof(opts), "ro,user_id=%u,allow_other\n", getuid());
    assert(!private_fuse(opts));
    snprintf(opts, sizeof(opts), "rw,user_id=%u\n", getuid() + 1);
    assert(!private_fuse(opts));
    umask(0077);
    const char *scratch = lab_scratch();
    char *base = NULL;
    assert(scratch && asprintf(&base, "%s/lurker-luks-XXXXXX", scratch) > 0);
    assert(mkdtemp(base) && !chdir(base));
    int dir = open(".", O_DIRECTORY | O_RDONLY);
    assert(private_dir(dir) && empty(dir));
    int fd = open("image", O_RDWR | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && !empty(dir));
    aliases(base, fd);
    struct stat source;
    assert(!fstat(fd, &source) && !flock(fd, LOCK_EX | LOCK_NB));
    assert(unattached(fd, &source, "missing-sysfs"));
    assert(fcntl(fd, F_GETLEASE) == F_UNLCK);
    int rival = open("image", O_RDONLY | O_NONBLOCK);
    assert(rival >= 0 && flock(rival, LOCK_EX | LOCK_NB) && errno == EWOULDBLOCK);
    assert(!close(rival));
    assert(!flock(fd, LOCK_UN));
    notices(dir);
    boundaries(fd, 512);
    boundaries(fd, 4096);
    callbacks(fd);
    faults(fd);
    input_controls(fd);
    protected_io(dir, fd);
    assert(!close(fd) && !unlink("image") && !close(dir) && !chdir("/") && !rmdir(base));
    free(base);
    puts("PASS LUKS transport controls");
    return 0;
}
