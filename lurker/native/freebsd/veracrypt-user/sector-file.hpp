// SPDX-License-Identifier: MIT
// FreeBSD, VeraCrypt 1.26.31. An already-opened descriptor stays owned by
// the supervisor until this object has been destroyed and close has succeeded.
#pragma once
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/file.h>
#include <sys/procctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <algorithm>
#include <memory>
#include <mutex>
#include <string.h>
#include "Volume/Volume.h"
#include "Volume/EncryptionModeXTS.h"

namespace lurker {
using namespace VeraCrypt;

struct Refused {};

inline void require(bool ok) {
    if (!ok)
        throw Refused{};
}

inline void require_login() {
    uid_t uid, euid, suid;
    gid_t gid, egid, sgid;
    require(!issetugid() && getresuid(&uid, &euid, &suid) == 0 &&
            uid != 0 && euid == uid && suid == uid &&
            getresgid(&gid, &egid, &sgid) == 0 &&
            gid != 0 && egid == gid && sgid == gid);
}

// Call in a dedicated child with only credential pipe 0 and ciphertext 3.
// Only the caller can bind the expected descriptor to an authorized source.
inline void confine(const struct stat &expected) {
    require_login();
    int tracing = PROC_TRACE_CTL_DISABLE;
    const struct rlimit core = {0, 0};
    require(setrlimit(RLIMIT_CORE, &core) == 0 &&
            procctl(P_PID, 0, PROC_TRACE_CTL, &tracing) == 0);
    closefrom(4);
    close(1);
    close(2);

    struct stat source{}, input{};
    const int flags = fcntl(3, F_GETFL);
    require(fstat(0, &input) == 0 && S_ISFIFO(input.st_mode) &&
            flags >= 0 && (flags & (O_ACCMODE | O_APPEND)) == O_RDWR &&
            fstat(3, &source) == 0 && S_ISREG(source.st_mode) &&
            source.st_uid == getuid() && source.st_dev == expected.st_dev &&
            source.st_ino == expected.st_ino && source.st_size == expected.st_size &&
            source.st_size >= TC_MIN_VOLUME_SIZE && source.st_size <= TC_MAX_VOLUME_SIZE &&
            source.st_size % TC_SECTOR_SIZE_FILE_HOSTED_VOLUME == 0 &&
            flock(3, LOCK_EX | LOCK_NB) == 0);
    cap_rights_t rights;
    require(cap_rights_limit(0, cap_rights_init(&rights, CAP_READ)) == 0);
    require(cap_rights_limit(3, cap_rights_init(&rights, CAP_PREAD, CAP_PWRITE,
                                                CAP_FSTAT, CAP_FSYNC)) == 0);
    require(cap_enter() == 0);
    // Check the lock budget before accepting the first credential byte.
    SecureBuffer reservation(256 * 1024);
}

inline shared_ptr<VolumePassword> credential(bool binary) {
    if (binary) {
        auto inputs = make_shared<KeyfileList>();
        inputs->push_back(make_shared<Keyfile>(FilesystemPath()));
        return Keyfile::ApplyListToPassword(inputs, {}, false);
    }
    SecureBuffer bytes(VolumePassword::MaxSize + 1);
    size_t used = 0;
    while (used < bytes.Size()) {
        const ssize_t count = read(0, bytes.Ptr() + used, bytes.Size() - used);
        if (count < 0 && errno == EINTR)
            continue;
        require(count >= 0);
        if (!count)
            break;
        used += count;
    }
    require(used > 0 && used <= VolumePassword::MaxSize &&
            !memchr(bytes.Ptr(), 0, used) && !memchr(bytes.Ptr(), '\n', used) &&
            !memchr(bytes.Ptr(), '\r', used));
    return make_shared<VolumePassword>(bytes.Ptr(), used);
}

class SectorFile {
    static constexpr size_t unit = TC_SECTOR_SIZE_FILE_HOSTED_VOLUME;
    Volume live;
    const off_t extent;
    bool failed = false;
    std::mutex serial;

    void check_size() const {
        struct stat st{};
        require(fstat(3, &st) == 0 && st.st_size == extent);
    }

    void check_header(const Volume &volume) const {
        const auto header = volume.GetHeader();
        const auto engine = volume.GetEncryptionAlgorithm();
        require(dynamic_cast<VolumeLayoutV2Normal *>(volume.GetLayout().get()) &&
                !volume.IsEncryptionNotCompleted() && !volume.IsMasterKeyVulnerable() &&
                !volume.IsInSystemEncryptionScope() && header->GetFlags() == 0 &&
                header->GetHiddenVolumeDataSize() == 0 &&
                header->GetEncryptedAreaStart() == TC_VOLUME_DATA_OFFSET &&
                volume.GetSectorSize() == unit && volume.GetHostSize() == uint64(extent) &&
                volume.GetSize() == uint64(extent) - TC_TOTAL_VOLUME_HEADERS_SIZE &&
                volume.GetEncryptedSize() == volume.GetSize() &&
                volume.GetProtectionType() == VolumeProtection::None &&
                dynamic_cast<Pkcs5HmacSha512 *>(volume.GetPkcs5Kdf().get()) &&
                dynamic_cast<EncryptionModeXTS *>(engine->GetMode().get()) &&
                engine->GetCiphers().size() == 1 &&
                (dynamic_cast<VeraCrypt::AES *>(engine.get()) || dynamic_cast<Serpent *>(engine.get()) ||
                 dynamic_cast<Twofish *>(engine.get())));
    }

    static bool same(const SecureBuffer &a, const SecureBuffer &b) {
        return a.Size() == 32 && b.Size() == a.Size() &&
               timingsafe_bcmp(a.Ptr(), b.Ptr(), a.Size()) == 0;
    }

public:
    SectorFile(const struct stat &expected, bool binary) : extent(expected.st_size) {
        confine(expected);
        auto password = credential(binary);
        require(close(0) == 0);
        auto source = make_shared<File>();
        source->AssignSystemHandle(3);
        Volume backup;
        for (Volume *view : {&live, &backup}) {
            view->Open(source, password, 0, make_shared<Pkcs5HmacSha512>(), {}, false,
                       VolumeProtection::None, {}, 0, {}, {}, VolumeType::Normal, view == &backup);
            check_header(*view);
        }
        password.reset();
        const auto first = live.GetEncryptionAlgorithm();
        const auto second = backup.GetEncryptionAlgorithm();
        require(first->GetName() == second->GetName() &&
                same(first->GetCiphers().front()->GetKey(), second->GetCiphers().front()->GetKey()) &&
                same(first->GetMode()->GetKey(), second->GetMode()->GetKey()));
        check_size();
    }

    off_t size() const { return extent - TC_TOTAL_VOLUME_HEADERS_SIZE; }

    int sync() {
        std::lock_guard<std::mutex> lock(serial);
        try {
            check_size();
            live.GetFile()->Flush();
        } catch (...) {
            failed = true;
        }
        return failed ? -EIO : 0;
    }

    // Serialize aligned and partial requests together, including their barriers.
    // Only the upstream Volume object addresses ciphertext or performs transforms.
    int transfer(off_t offset, size_t count, char *output, const char *input) {
        std::lock_guard<std::mutex> lock(serial);
        if (failed)
            return -EIO;
        if (!!output == !!input || offset < 0 || offset > size() ||
            count > 256 * 1024 || count > size_t(size() - offset))
            return -EINVAL;
        try {
            check_size();
            SecureBuffer block(8192);
            size_t done = 0;
            while (done < count) {
                const size_t skip = offset % unit;
                const size_t take = std::min(count - done, block.Size() - skip);
                const size_t whole = ((take + skip + unit - 1) / unit) * unit;
                const off_t start = offset - skip;
                auto bytes = block.GetRange(0, whole);
                if (output || take != whole)
                    live.ReadSectors(bytes, start);
                if (input) {
                    memcpy(block.Ptr() + skip, input + done, take);
                    live.WriteSectors(bytes, start);
                } else {
                    memcpy(output + done, block.Ptr() + skip, take);
                }
                done += take;
                offset += take;
            }
            check_size();
            if (input && count)
                live.GetFile()->Flush();
            return static_cast<int>(done);
        } catch (...) {
            failed = true;
            if (output)
                explicit_bzero(output, count);
            return -EIO;
        }
    }
};
}
