/* SPDX-License-Identifier: GPL-3.0-only */
/* Private interface to one pinned cryptsetup build, never the system ABI. */
#include "config.h"
#include "storage.h"
#include <errno.h>
#include <fcntl.h>
#include <gcrypt.h>
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "internal.h"
#include "luks1/luks.h"
#include "luks2/luks2.h"

#define MIB (1024u * 1024)
#define KEY_BYTES 64
#define MAX_IO (128u * 1024)

struct storage {
    struct crypt_storage *ctx;
    int fd;
    uint64_t start, size;
    uint32_t unit;
};

static void quiet(int level, const char *message, void *unused)
{
    (void)level;
    (void)message;
    (void)unused;
}

/*
 * libgcrypt can warn and continue on failed mlock. Reserve nearly its
 * entire fixed pool before initialization completes, verify the covered
 * pages and require a successful lock ourselves. No secure pool expansion.
 * The private patch requests secure cipher and hash contexts. Argon2's
 * large workspace belongs to libargon2 outside this pool.
 */
int storage_prepare(void)
{
    static bool ready;
    const size_t pool = 256 * 1024;
    long page = sysconf(_SC_PAGESIZE);
    if (ready)
        return 0;
    if (page != 4096 || !gcry_check_version("1.10.0") ||
        gcry_control(GCRYCTL_INITIALIZATION_FINISHED_P) ||
        gcry_control(GCRYCTL_INIT_SECMEM, (unsigned)pool, 0))
        return -ENOTSUP;
    void *test = gcry_malloc_secure(pool - 256);
    if (!test)
        return -ENOMEM;
    uintptr_t base = (uintptr_t)test & ~(uintptr_t)(page - 1);
    bool locked = (uintptr_t)test - base <= 256 &&
                  gcry_is_secure((void *)base) &&
                  gcry_is_secure((void *)(base + pool - 1)) &&
                  !madvise((void *)base, pool, MADV_DONTDUMP) &&
                  !mlock((void *)base, pool);
    gcry_free(test);
    if (!locked || gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0))
        return -ENOMEM;
    crypt_set_log_callback(NULL, quiet, NULL);
    if (gcry_fips_mode_active() || init_crypto(NULL))
        return -ENOTSUP;
    ready = true;
    return 0;
}

/*
 * Keep the caller's exclusive lock continuously. A second open of the
 * source would deadlock on cryptsetup's metadata flock. Give its parser
 * a sealed, private copy of just the expected ciphertext prefix and one
 * sparse unit for its device size checks. Every upstream reopen addresses
 * this immutable inode. No path to the source is handed to the library.
 */
static int snapshot(int fd, size_t prefix)
{
    unsigned char block[65536];
    int copy = memfd_create("luks-metadata", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (copy < 0)
        return -errno;
    if (ftruncate(copy, (off_t)prefix + 4096))
        goto fail;
    for (size_t i = 0; i < prefix; i += sizeof(block)) {
        if (pread(fd, block, sizeof(block), i) != sizeof(block) ||
            pwrite(copy, block, sizeof(block), i) != sizeof(block))
            goto fail;
    }
    if (fcntl(copy, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_WRITE))
        goto fail;
    return copy;
fail:
    close(copy);
    return -EIO;
}

static bool same_stat(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_size == b->st_size && a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static bool xts(const char *spec)
{
    return spec && (!strcmp(spec, "aes-xts-plain64") ||
                    !strcmp(spec, "serpent-xts-plain64") ||
                    !strcmp(spec, "twofish-xts-plain64"));
}

static bool admit_luks1(struct crypt_device *cd)
{
    const struct luks_phdr *h = crypt_get_hdr(cd, CRYPT_LUKS1);
    if (!h || strcmp(h->hashSpec, "sha512") || h->mkDigestIterations < 1000 ||
        h->mkDigestIterations > 4000000)
        return false;
    unsigned active = 0;
    uint64_t work = 0;
    for (int i = 0; i < LUKS_NUMKEYS; ++i) {
        if (h->keyblock[i].active == LUKS_KEY_DISABLED)
            continue;
        if (h->keyblock[i].active != LUKS_KEY_ENABLED ||
            h->keyblock[i].passwordIterations < 100000)
            return false;
        work += h->keyblock[i].passwordIterations;
        active++;
    }
    return active && work <= 64000000;
}

static bool fields(json_object *obj, int count)
{
    return json_object_is_type(obj, json_type_object) && json_object_object_length(obj) == count;
}

static json_object *member(json_object *obj, const char *name)
{
    json_object *v = NULL;
    if (json_object_is_type(obj, json_type_object))
        json_object_object_get_ex(obj, name, &v);
    return v;
}

static bool matches(json_object *obj, const char *name, const char *value)
{
    json_object *v = member(obj, name);
    return json_object_is_type(v, json_type_string) &&
           (size_t)json_object_get_string_len(v) == strlen(value) &&
           !strcmp(json_object_get_string(v), value);
}

static bool hash_allowed(json_object *obj)
{
    return matches(obj, "hash", "sha256") || matches(obj, "hash", "sha512");
}

static bool within(json_object *obj, const char *name, uint64_t min, uint64_t max)
{
    json_object *v = member(obj, name);
    return json_object_is_type(v, json_type_int) && json_object_get_uint64(v) >= min &&
           json_object_get_uint64(v) <= max;
}

/* Inspect upstream's validated object, including the DEFAULT segment
 * association of every slot. No separate on-disk parser or activation. */
static bool admit_luks2(struct crypt_device *cd)
{
    const struct luks2_hdr *h = crypt_get_hdr(cd, CRYPT_LUKS2);
    if (!h || !fields(h->jobj, 5) || !fields(member(h->jobj, "tokens"), 0))
        return false;
    json_object *segments = member(h->jobj, "segments");
    json_object *seg = member(segments, "0");
    json_object *digests = member(h->jobj, "digests");
    json_object *digest = member(digests, "0");
    json_object *cfg = member(h->jobj, "config");
    json_object *slots = member(h->jobj, "keyslots");
    if (!fields(segments, 1) || !fields(seg, 6) || !matches(seg, "type", "crypt") ||
        !matches(seg, "offset", "16777216") || !matches(seg, "size", "dynamic") ||
        !matches(seg, "iv_tweak", "0") || !matches(seg, "encryption", crypt_get_cipher_spec(cd)) ||
        !fields(cfg, 2) || !matches(cfg, "json_size", "12288") ||
        !matches(cfg, "keyslots_size", "16744448") ||
        !fields(digests, 1) || !fields(digest, 7) || !matches(digest, "type", "pbkdf2") ||
        !hash_allowed(digest) || !within(digest, "iterations", 1000, 4000000) ||
        !json_object_is_type(slots, json_type_object))
        return false;
    int active = 0;
    uint64_t work = 0;
    for (int i = 0; i < LUKS2_KEYSLOTS_MAX; ++i) {
        char name[12];
        snprintf(name, sizeof(name), "%d", i);
        json_object *slot = member(slots, name);
        if (!slot)
            continue;
        json_object *af = member(slot, "af");
        json_object *area = member(slot, "area");
        json_object *kdf = member(slot, "kdf");
        crypt_keyslot_info status = crypt_keyslot_status(cd, i);
        size_t keylen = 0;
        const char *enc = crypt_keyslot_get_encryption(cd, i, &keylen);
        if ((status != CRYPT_SLOT_ACTIVE && status != CRYPT_SLOT_ACTIVE_LAST) ||
            !fields(slot, 5) || !matches(slot, "type", "luks2") ||
            !within(slot, "key_size", KEY_BYTES, KEY_BYTES) ||
            !fields(af, 3) || !matches(af, "type", "luks1") ||
            !within(af, "stripes", LUKS_STRIPES, LUKS_STRIPES) || !hash_allowed(af) ||
            !fields(area, 5) || !matches(area, "type", "raw") ||
            !matches(area, "size", "258048") || !xts(enc) || keylen != KEY_BYTES ||
            !matches(area, "encryption", enc) ||
            !fields(kdf, 5) || !matches(kdf, "type", "argon2id") ||
            !within(kdf, "time", 4, 128) || !within(kdf, "memory", 65536, 2097152) ||
            !within(kdf, "cpus", 1, 4))
            return false;
        work += json_object_get_uint64(member(kdf, "time")) *
                json_object_get_uint64(member(kdf, "memory"));
        active++;
    }
    return active > 0 && active <= 8 && active == json_object_object_length(slots) &&
           work <= 128ULL * 1024 * 1024;
}

int storage_open(struct storage **out, int fd, int version, const void *secret, size_t len)
{
    struct stat before, after;
    struct crypt_device *cd = NULL;
    char path[64];
    char *key = NULL;
    size_t keylen = KEY_BYTES;
    int flags = fcntl(fd, F_GETFL);
    if (!out || !secret || !len || len > 8 * MIB || (version != 1 && version != 2) ||
        flags < 0 || (flags & O_APPEND) || fstat(fd, &before) || !S_ISREG(before.st_mode))
        return -EINVAL;
    *out = NULL;
    size_t prefix = (version == 1 ? 2 : 16) * MIB;
    if (before.st_size <= (off_t)prefix || before.st_size % 512)
        return -EINVAL;
    if (flock(fd, LOCK_EX | LOCK_NB))
        return -errno;
    int r = storage_prepare();
    if (r < 0)
        return r;
    int copy = snapshot(fd, prefix);
    if (copy < 0)
        return copy;
    struct storage *s = calloc(1, sizeof(*s));
    r = -ENOMEM;
    if (!s)
        goto done;
    snprintf(path, sizeof(path), "/proc/self/fd/%d", copy);
    crypt_set_log_callback(NULL, quiet, NULL);
    r = crypt_init(&cd, path);
    if (r < 0)
        goto done;
    r = crypt_load(cd, version == 1 ? CRYPT_LUKS1 : CRYPT_LUKS2, NULL);
    if (r < 0)
        goto done;
    s->unit = crypt_get_sector_size(cd);
    s->fd = fd;
    s->start = prefix;
    s->size = before.st_size - prefix;
    r = -ENOTSUP;
    if (!xts(crypt_get_cipher_spec(cd)) || crypt_get_data_offset(cd) != prefix / 512 ||
        crypt_get_iv_offset(cd) || crypt_get_volume_key_size(cd) != KEY_BYTES ||
        (s->unit != 512 && (version != 2 || s->unit != 4096)) || s->size % s->unit ||
        !(version == 1 ? admit_luks1(cd) : admit_luks2(cd)))
        goto done;
    key = crypt_safe_alloc(KEY_BYTES);
    if (!key) {
        r = -ENOMEM;
        goto done;
    }
    r = crypt_volume_key_get(cd, CRYPT_ANY_SLOT, key, &keylen, secret, len);
    if (r < 0)
        goto done;
    r = -EINVAL;
    const char *cipher = crypt_get_cipher(cd);
    const char *mode = crypt_get_cipher_mode(cd);
    if (!cipher || !mode || keylen != KEY_BYTES)
        goto done;
    /* Stock LUKS sets no CRYPT_ACTIVATE_IV_LARGE_SECTORS. Addressing
     * stays in 512-byte sectors even when the cipher unit is 4096. */
    r = crypt_storage_init(&s->ctx, s->unit, cipher, mode, key, keylen, false);
    if (!r && crypt_storage_kernel_only(s->ctx))
        r = -ENOTSUP;
    if (!r && (fstat(fd, &after) || !same_stat(&before, &after)))
        r = -ESTALE;
done:
    crypt_safe_free(key);
    crypt_free(cd);
    if (close(copy) && !r)
        r = -EIO;
    if (r)
        storage_close(s);
    else
        *out = s;
    return r;
}

uint64_t storage_size(const struct storage *s) { return s->size; }
uint32_t storage_unit(const struct storage *s) { return s->unit; }

static int check_range(const struct storage *s, uint64_t offset, size_t len)
{
    struct stat st;
    if (!len || len > MAX_IO || offset % s->unit || len % s->unit ||
        offset > s->size || len > s->size - offset)
        return -EINVAL;
    if (fstat(s->fd, &st) || (uint64_t)st.st_size != s->start + s->size)
        return -ESTALE;
    return 0;
}

int storage_read(struct storage *s, uint64_t offset, void *buffer, size_t len)
{
    int r = check_range(s, offset, len);
    if (r)
        return r;
    ssize_t n = pread(s->fd, buffer, len, s->start + offset);
    if (n != (ssize_t)len)
        return n < 0 ? -errno : -EIO;
    return crypt_storage_decrypt(s->ctx, offset / 512, len, buffer);
}

int storage_write(struct storage *s, uint64_t offset, const void *buffer, size_t len)
{
    int r = check_range(s, offset, len);
    if (r)
        return r;
    char *tmp = crypt_safe_alloc(len);
    if (!tmp)
        return -ENOMEM;
    crypt_safe_memcpy(tmp, buffer, len);
    r = crypt_storage_encrypt(s->ctx, offset / 512, len, tmp);
    if (!r) {
        ssize_t n = pwrite(s->fd, tmp, len, s->start + offset);
        if (n != (ssize_t)len)
            r = n < 0 ? -errno : -EIO;
    }
    crypt_safe_free(tmp);
    return r;
}

void storage_close(struct storage *s)
{
    if (!s)
        return;
    crypt_storage_destroy(s->ctx);
    free(s);
}
