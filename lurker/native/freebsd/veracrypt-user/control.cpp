// SPDX-License-Identifier: MIT
// Destructive controls are restricted to an unlinked private disposable copy.
#include "fuse-file.hpp"
#include <fuse_lowlevel.h>

// Use the host's real FUSE stacking API with a descriptorless channel. Only
// this test process synthesizes request identities. No kernel mount is made.
struct Channel {
    fuse_chan_ops methods{};
    char name[8] = "control";
    char *argv[2] = {name, nullptr};
    fuse_args args = FUSE_ARGS_INIT(1, argv);
    fuse *session;
    fuse_fs *fs;

    explicit Channel(lurker::FileView &view) {
        auto ops = lurker::FileView::operations();
        auto *channel = fuse_chan_new(&methods, -1, 256 * 1024, nullptr);
        lurker::require(channel != nullptr);
        session = fuse_new(channel, &args, &ops, sizeof ops, &view);
        lurker::require(session != nullptr);
        fs = fuse_fs_new(&ops, sizeof ops, &view);
        lurker::require(fs != nullptr);
    }

    ~Channel() {
        fuse_fs_destroy(fs);
        fuse_destroy(session);
        fuse_opt_free_args(&args);
    }
};

int main(int argc, char **argv) {
    using namespace lurker;
    try {
        require_login();
        require(argc == 3 && (strcmp(argv[1], "password") == 0 || strcmp(argv[1], "keyfile") == 0));
        const bool write = strcmp(argv[2], "write") == 0;
        const bool fault = strcmp(argv[2], "fault") == 0;
        require(write || fault || strcmp(argv[2], "verify") == 0);
        require(fuse_version() == 29);
        struct stat st{};
        require(fstat(3, &st) == 0 && st.st_nlink == 0 && (st.st_mode & 07777) == 0600);
        {
            SectorFile file(st, strcmp(argv[1], "keyfile") == 0);
            require(open("/", O_RDONLY) == -1 && errno == ECAPMODE);
            require(ftruncate(3, st.st_size) == -1 && errno == ENOTCAPABLE);
            char bytes[16384]{};
            require(file.transfer(-1, 1, bytes, nullptr) == -EINVAL);
            require(file.transfer(file.size(), 1, nullptr, bytes) == -EINVAL);
            require(file.transfer(file.size() - 1, 2, nullptr, bytes) == -EINVAL);
            require(file.transfer(0, SIZE_MAX, bytes, nullptr) == -EINVAL);
            FileView view(file);
            Channel channel(view);
            auto *fs = channel.fs;
            auto *ctx = fuse_get_context();
            require(ctx != nullptr);
            const char *path = "/volume";
            struct stat info{};
            fuse_file_info handle{};
            ctx->uid = 0;
            require(fuse_fs_getattr(fs, path, &info) == -EACCES);
            ctx->uid = getuid() + 1;
            require(fuse_fs_open(fs, path, &handle) == -EACCES);
            ctx->uid = getuid();
            require(fuse_fs_getattr(fs, "/", &info) == 0 && info.st_mode == (S_IFDIR | 0700));
            require(fuse_fs_getattr(fs, path, &info) == 0 && info.st_mode == (S_IFREG | 0600) &&
                    info.st_size == file.size() && info.st_uid == getuid() && info.st_nlink == 1);
            require(fuse_fs_open(fs, "/bogus", &handle) == -ENOENT);
            require(fuse_fs_truncate(fs, path, 0) == -ENOSYS);
            handle.flags = O_RDWR | O_TRUNC;
            require(fuse_fs_open(fs, path, &handle) == -EINVAL);
            handle.flags = O_RDONLY;
            require(fuse_fs_open(fs, path, &handle) == 0);
            require(fuse_fs_write(fs, path, bytes, 1, 0, &handle) == -EBADF);
            auto stale = handle;
            require(fuse_fs_release(fs, path, &handle) == 0);
            handle.flags = O_RDWR;
            require(fuse_fs_open(fs, path, &handle) == 0 && handle.direct_io && !handle.keep_cache);
            require(fuse_fs_open(fs, path, &stale) == -EBUSY);
            require(fuse_fs_write(fs, path, bytes, 1, 0, &stale) == -EBADF);
            require(fuse_fs_read(fs, path, bytes, 1, file.size(), &handle) == 0);
            require(fuse_fs_read(fs, path, bytes, 8, file.size() - 1, &handle) == 1);
            require(fuse_fs_write(fs, path, bytes, 1, file.size(), &handle) == -EINVAL);
            if (fault) {
                // Drop the sync right. A failed ciphertext barrier must stay visible.
                cap_rights_t rights;
                require(cap_rights_limit(3, cap_rights_init(&rights, CAP_PREAD, CAP_PWRITE, CAP_FSTAT)) == 0);
                require(file.sync() == -EIO && file.transfer(0, 1, nullptr, bytes) == -EIO);
                require(fuse_fs_fsync(fs, path, 0, &handle) == -EIO);
                require(fuse_fs_release(fs, path, &handle) == -EIO);
                return 0;
            }
            unsigned char region = 0;
            for (off_t base : {off_t(0), file.size() / 2, file.size() - off_t(sizeof bytes)}) {
                char reference[sizeof bytes];
                memset(reference, ++region, sizeof reference);
                if (write)
                    require(fuse_fs_write(fs, path, reference, sizeof reference, base, &handle) == sizeof reference);
                memset(reference + 511, 0x37, 8194);
                if (write)
                    require(fuse_fs_write(fs, path, reference + 511, 8194, base + 511, &handle) == 8194);
                require(fuse_fs_read(fs, path, bytes, sizeof bytes, base, &handle) == sizeof bytes);
                require(memcmp(bytes, reference, sizeof bytes) == 0);
            }
            require(fuse_fs_flush(fs, path, &handle) == 0);
            require(fuse_fs_fsync(fs, path, 0, &handle) == 0);
            require(fuse_fs_release(fs, path, &handle) == 0);
            require(fuse_fs_read(fs, path, bytes, 1, 0, &handle) == -EBADF);
            require(file.sync() == 0);
        }
        require(close(3) == 0);
        return 0;
    } catch (const std::bad_alloc &) {
        return 71;
    } catch (const PasswordException &) {
        return 72;
    } catch (const Refused &) {
        return 73;
    } catch (...) {
        return 74;
    }
}
