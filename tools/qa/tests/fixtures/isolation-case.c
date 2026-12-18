/* Inert file-case harness control. This is not encryption or a Lurker build.
 * It exercises private prompts and owned output lifecycle only. */
#include <sys/stat.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#if !defined(PUBLIC_INPUT_BYTES) || PUBLIC_INPUT_BYTES != 184292
#error Assign the fixed public input size explicitly
#endif

static int line(int tty, char *output, size_t capacity)
{
    size_t count = 0;
    char byte;
    while (read(tty, &byte, 1) == 1) {
        if (byte == '\n') {
            output[count] = '\0';
            return count == 64 ? 0 : 1;
        }
        if (count + 1 >= capacity || byte < 32 || byte > 126)
            return 2;
        output[count++] = byte;
    }
    return 3;
}

static int prompts(int confirm)
{
    struct termios original, hidden;
    char first[257], second[257];
    int tty = open("/dev/tty", O_RDWR | O_NOCTTY);
    int status;
    if (tty < 0 || tcgetattr(tty, &original) != 0)
        return 10;
    hidden = original;
    hidden.c_lflag &= ~(ECHO | ECHONL);
    const char *prompt = confirm ? "New passphrase: " : "Passphrase: ";
    if (tcsetattr(tty, TCSANOW, &hidden) != 0 || write(tty, prompt, strlen(prompt)) != (ssize_t)strlen(prompt))
        return 11;
    status = line(tty, first, sizeof(first));
    if (!status && confirm) {
        if (write(tty, "\nConfirm new passphrase: ", 25) != 25)
            status = 12;
        else
            status = line(tty, second, sizeof(second)) || strcmp(first, second);
    }
    if (tcsetattr(tty, TCSANOW, &original) != 0 || close(tty) != 0)
        return 13;
    /* Do not print, write, encode or hash these private inputs. */
    memset(first, 0, sizeof(first));
    memset(second, 0, sizeof(second));
    return status ? 14 : 0;
}

static int copy_control(const char *source, const char *destination, int decrypt)
{
    static const char prefix[] = "INERT LURKER LAB FILE CONTROL\n";
    char buffer[8192];
    struct stat info;
    ssize_t count;
    off_t total = 0;
    int input = open(source, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    int output;
    if (input < 0 || fstat(input, &info) != 0 || !S_ISREG(info.st_mode))
        return 20;
    output = open(destination, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (output < 0)
        return 21;
    if (decrypt) {
        if (read(input, buffer, sizeof(prefix) - 1) != sizeof(prefix) - 1 || memcmp(buffer, prefix, sizeof(prefix) - 1))
            return 22;
    } else if (write(output, prefix, sizeof(prefix) - 1) != sizeof(prefix) - 1) {
        return 23;
    }
    while ((count = read(input, buffer, sizeof(buffer))) > 0) {
        ssize_t offset = 0;
        while (offset < count) {
            ssize_t written = write(output, buffer + offset, count - offset);
            if (written <= 0)
                return 24;
            offset += written;
        }
        total += count;
    }
    if (count < 0 || total != PUBLIC_INPUT_BYTES || fsync(output) != 0 || close(output) != 0 || close(input) != 0)
        return 25;
    return 0;
}

int main(int argc, char **argv)
{
    int decrypt, status;
    if (getuid() == 0 || getuid() != geteuid() || getgid() != getegid() || !isatty(0) || !isatty(1) || !isatty(2))
        return 100;
    if (argc != 7 || strcmp(argv[2], "--method") || strcmp(argv[4], "--passphrase"))
        return 101;
    decrypt = !strcmp(argv[1], "decrypt");
    if (strcmp(argv[1], "encrypt") && !decrypt)
        return 102;
    status = prompts(!decrypt);
    if (status)
        return status;
    if (!strcmp(argv[3], "gnupg")) {
        puts("GnuPG is unavailable. Install gpg and make it available on PATH.");
        return 7;
    }
    if (!strcmp(argv[3], "openssl")) {
        puts("OpenSSL 3 or newer is required for CMS. Install OpenSSL or add its executable to PATH.");
        return 7;
    }
    if (strcmp(argv[3], "age") || strcmp(argv[5], decrypt ? "/work/payload/encrypted.age" : "/work/payload/input.pdf")
        || strcmp(argv[6], decrypt ? "/work/payload/restored.pdf" : "/work/payload/encrypted.age"))
        return 103;
    return copy_control(argv[5], argv[6], decrypt);
}
