// SPDX-License-Identifier: MIT
// Destructive controls are restricted to an unlinked private disposable copy.
#define FUSE_USE_VERSION 26
#include <fuse.h>
#include "sector-file.hpp"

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
            if (fault) {
                // Drop the sync right. A failed ciphertext barrier must stay visible.
                cap_rights_t rights;
                require(cap_rights_limit(3, cap_rights_init(&rights, CAP_PREAD, CAP_PWRITE, CAP_FSTAT)) == 0);
                require(file.sync() == -EIO && file.transfer(0, 1, nullptr, bytes) == -EIO);
                require(file.sync() == -EIO);
                return 0;
            }
            unsigned char region = 0;
            for (off_t base : {off_t(0), file.size() / 2, file.size() - off_t(sizeof bytes)}) {
                char reference[sizeof bytes];
                memset(reference, ++region, sizeof reference);
                if (write)
                    require(file.transfer(base, sizeof reference, nullptr, reference) == sizeof reference);
                memset(reference + 511, 0x37, 8194);
                if (write)
                    require(file.transfer(base + 511, 8194, nullptr, reference + 511) == 8194);
                require(file.transfer(base, sizeof bytes, bytes, nullptr) == sizeof bytes);
                require(memcmp(bytes, reference, sizeof bytes) == 0);
            }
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
