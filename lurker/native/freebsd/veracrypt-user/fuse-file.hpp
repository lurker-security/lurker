// SPDX-License-Identifier: MIT
// FUSE 2 callback table. A single-threaded fuse_loop owns one view and one
// active opener. The supervisor must independently verify the mount and
// unmount. No mounting, process launch or option parsing happens here.
#pragma once
#define FUSE_USE_VERSION 26
#include <fuse.h>
#include "sector-file.hpp"

namespace lurker {
class FileView {
    SectorFile &file;
    uint64_t generation = 0;
    bool active = false;
    bool writable = false;

    static FileView *caller() {
        auto *ctx = fuse_get_context();
        return ctx && ctx->uid != 0 && ctx->uid == geteuid()
                   ? static_cast<FileView *>(ctx->private_data) : nullptr;
    }

    static bool volume(const char *path) {
        return path && strcmp(path, "/volume") == 0;
    }

    bool owns(const char *path, const fuse_file_info *handle) const {
        return volume(path) && handle && active && handle->fh == generation;
    }

    static int attributes(const char *path, struct stat *out) {
        auto *view = caller();
        if (!view)
            return -EACCES;
        *out = {};
        out->st_uid = geteuid();
        out->st_gid = getegid();
        if (path && strcmp(path, "/") == 0) {
            out->st_mode = S_IFDIR | 0700;
            out->st_nlink = 2;
            out->st_ino = 1;
        } else if (volume(path)) {
            out->st_mode = S_IFREG | 0600;
            out->st_nlink = 1;
            out->st_ino = 2;
            out->st_size = view->file.size();
            out->st_blocks = out->st_size / 512;
        } else {
            return -ENOENT;
        }
        return 0;
    }

    static int list(const char *path, void *buf, fuse_fill_dir_t fill, off_t, fuse_file_info *) {
        if (!caller())
            return -EACCES;
        if (!path || strcmp(path, "/"))
            return -ENOENT;
        for (const auto *name : {".", "..", "volume"})
            if (fill(buf, name, nullptr, 0))
                break;
        return 0;
    }

    static int acquire(const char *path, fuse_file_info *handle) {
        auto *view = caller();
        if (!view)
            return -EACCES;
        if (!volume(path))
            return -ENOENT;
        if (!handle || (handle->flags & (O_APPEND | O_CREAT | O_TRUNC)) ||
            ((handle->flags & O_ACCMODE) != O_RDONLY && (handle->flags & O_ACCMODE) != O_RDWR))
            return -EINVAL;
        if (view->active || view->generation == UINT64_MAX)
            return -EBUSY;
        view->active = true;
        view->writable = (handle->flags & O_ACCMODE) == O_RDWR;
        handle->fh = ++view->generation;
        handle->direct_io = 1;
        handle->keep_cache = 0;
        return 0;
    }

    static int read_data(const char *path, char *buf, size_t size, off_t off, fuse_file_info *handle) {
        auto *view = caller();
        if (!view || !view->owns(path, handle))
            return -EBADF;
        if (off < 0 || size > 256 * 1024)
            return -EINVAL;
        if (off >= view->file.size())
            return 0;
        return view->file.transfer(off, std::min(size, size_t(view->file.size() - off)), buf, nullptr);
    }

    static int write_data(const char *path, const char *buf, size_t size, off_t off, fuse_file_info *handle) {
        auto *view = caller();
        if (!view || !view->owns(path, handle) || !view->writable)
            return -EBADF;
        return view->file.transfer(off, size, nullptr, buf);
    }

    static int flush(const char *path, fuse_file_info *handle) {
        auto *view = caller();
        return view && view->owns(path, handle) ? view->file.sync() : -EBADF;
    }

    static int release(const char *path, fuse_file_info *handle) {
        auto *view = caller();
        if (!view || !view->owns(path, handle))
            return -EBADF;
        view->active = false;
        return view->file.sync();
    }

public:
    explicit FileView(SectorFile &file) : file(file) {}

    static fuse_operations operations() {
        fuse_operations ops{};
        ops.getattr = attributes;
        ops.readdir = list;
        ops.open = acquire;
        ops.read = read_data;
        ops.write = write_data;
        ops.flush = flush;
        ops.fsync = [](const char *p, int, fuse_file_info *fi) { return flush(p, fi); };
        ops.release = release;
        return ops;
    }
};
}
