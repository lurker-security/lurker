/* Native device access after chroot and permanent privilege removal. */
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

int main(void)
{
    struct stat info;
    char bytes[32];
    int descriptor;
    static const char message[] = "native isolated file I/O control\n";

    if (getuid() == 0 || getuid() != geteuid() || getgid() != getegid())
        return 10;
    if (!isatty(0) || !isatty(1) || !isatty(2))
        return 11;
    descriptor = open("/dev/tty", O_RDWR | O_NOCTTY);
    if (descriptor < 0)
        return 12;
    if (!isatty(descriptor) || tcgetpgrp(descriptor) != getpgrp())
        return 13;
    if (close(descriptor) != 0)
        return 14;

    descriptor = open("/dev/null", O_RDWR);
    if (descriptor < 0 || fstat(descriptor, &info) != 0 || !S_ISCHR(info.st_mode))
        return 20;
    if (write(descriptor, "x", 1) != 1 || read(descriptor, bytes, 1) != 0)
        return 21;
    if (close(descriptor) != 0)
        return 22;

    descriptor = open("/dev/urandom", O_RDONLY | O_NONBLOCK);
    if (descriptor < 0 || fstat(descriptor, &info) != 0 || !S_ISCHR(info.st_mode))
        return 30;
    if (read(descriptor, bytes, sizeof(bytes)) != sizeof(bytes))
        return 31;
    if (close(descriptor) != 0)
        return 32;

    descriptor = open("/dev/random", O_RDONLY | O_NONBLOCK);
    if (descriptor < 0 || fstat(descriptor, &info) != 0 || !S_ISCHR(info.st_mode))
        return 40;
    if (close(descriptor) != 0)
        return 41;
    if (stat("/dev/devfs", &info) == 0) {
        descriptor = open("/dev/devfs", O_RDWR);
        if (descriptor >= 0 || (errno != EACCES && errno != EPERM))
            return 42;
    }
#ifdef PUBLIC_INPUT_BYTES
    descriptor = open("/work/payload/input.pdf", O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (descriptor < 0 || fstat(descriptor, &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_uid != getuid() || info.st_gid != getgid()
        || (info.st_mode & 07777) != 0600 || info.st_nlink != 1
        || info.st_size != PUBLIC_INPUT_BYTES)
        return 60;
    if (read(descriptor, bytes, 5) != 5 || bytes[0] != '%' || bytes[1] != 'P'
        || bytes[2] != 'D' || bytes[3] != 'F' || bytes[4] != '-')
        return 61;
    {
        ssize_t count;
        off_t total = 5;
        while ((count = read(descriptor, bytes, sizeof(bytes))) > 0)
            total += count;
        if (count < 0 || total != PUBLIC_INPUT_BYTES || close(descriptor) != 0)
            return 62;
    }
#endif
    return write(STDOUT_FILENO, message, sizeof(message) - 1) == sizeof(message) - 1 ? 0 : 50;
}
