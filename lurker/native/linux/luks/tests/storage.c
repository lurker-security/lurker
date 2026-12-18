/* SPDX-License-Identifier: GPL-3.0-only */
/* Build-only controls. Never open an external image or create a mapping. */
#include "../storage.c"
#include <sys/resource.h>
#include <sys/wait.h>

static void lock_failure(void)
{
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        assert(!setrlimit(RLIMIT_MEMLOCK, &(struct rlimit){0, 0}));
        assert(storage_prepare() < 0);
        _exit(0);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void)
{
    lock_failure();
    assert(!storage_prepare());
    int fd = memfd_create("test", MFD_CLOEXEC);
    assert(fd >= 0 && !ftruncate(fd, 32 * MIB));
    assert(!flock(fd, LOCK_EX | LOCK_NB));
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    int other = open(path, O_RDONLY);
    assert(other >= 0 && flock(other, LOCK_SH | LOCK_NB) && errno == EWOULDBLOCK);
    struct storage *out = NULL;
    assert(storage_open(&out, other, 2, "x", 1) == -EWOULDBLOCK);
    assert(storage_open(&out, fd, 2, "x", 1) < 0 && !out);
    assert(storage_open(&out, fd, 1, "x", 1) < 0 && !out);
    assert(flock(other, LOCK_EX | LOCK_NB) && errno == EWOULDBLOCK);

    int hdr = snapshot(fd, 2 * MIB);
    assert(hdr >= 0 && pwrite(hdr, "x", 1, 0) < 0 && errno == EPERM);
    assert(ftruncate(hdr, 0) < 0 && errno == EPERM);
    assert(!close(hdr));

    struct storage s = {.fd = fd, .size = 30 * MIB, .start = 2 * MIB, .unit = 4096};
    assert(!check_range(&s, s.size - 4096, 4096));
    assert(check_range(&s, UINT64_MAX - 4095, 4096) == -EINVAL);
    assert(check_range(&s, 512, 4096) == -EINVAL);
    assert(check_range(&s, s.size, 4096) == -EINVAL);
    assert(check_range(&s, 0, 512) == -EINVAL);
    assert(check_range(&s, 0, 2 * MAX_IO) == -EINVAL);
    assert(!ftruncate(fd, 31 * MIB));
    assert(check_range(&s, 0, 4096) == -ESTALE);
    assert(!close(other) && !close(fd));
    return 0;
}
