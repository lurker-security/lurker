/* SPDX-License-Identifier: GPL-3.0-only */
/* Build-only controls. Never open an external image or create a mapping. */
#include "../storage.c"
#include <sys/resource.h>
#include <sys/wait.h>

#ifdef NDEBUG
#error "storage controls require assertions"
#endif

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

/* This checks the adapter boundary only. The builder separately requires
 * upstream known-answer tests. An independent dm-crypt comparison remains
 * mandatory for interoperability qualification. */
static void transfer_units(int fd, int readonly, const char *cipher, uint32_t unit)
{
    struct storage s = {.fd = fd, .size = 30 * MIB, .start = 2 * MIB, .unit = unit};
    const unsigned char test_key[KEY_BYTES] = {1, 2, 3, 4};
    assert(!crypt_storage_init(&s.ctx, unit, cipher, "xts-plain64", test_key, KEY_BYTES, false));
    assert(!crypt_storage_kernel_only(s.ctx));
    char data[8192] = {42}, check[8192];
    size_t len = 2 * unit;
    uint64_t last = s.size - len;
    data[len - 1] = 7;
    assert(!storage_write(&s, 0, data, len));
    assert(!storage_write(&s, last, data, len));
    assert(!fsync(fd));
    assert(pread(fd, check, len, s.start) == (ssize_t)len && memcmp(check, data, len));
    assert(!storage_read(&s, last, check, len) && !memcmp(data, check, len));
    assert(!storage_read(&s, unit, check, unit) && !memcmp(data + unit, check, unit));
    assert(storage_write(&s, last + unit, data, len) == -EINVAL);
    s.fd = readonly;
    assert(storage_write(&s, 0, data, len) == -EBADF);
    assert(!storage_read(&s, 0, check, len) && !memcmp(data, check, len));
    crypt_storage_destroy(s.ctx);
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

    const char *ciphers[] = {"aes", "serpent", "twofish"};
    for (size_t i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); ++i) {
        transfer_units(fd, other, ciphers[i], 512);
        transfer_units(fd, other, ciphers[i], 4096);
    }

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
