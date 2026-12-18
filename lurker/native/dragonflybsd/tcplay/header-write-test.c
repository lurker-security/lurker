/* Build-only control for the exact patched tcplay header writer. */
#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int closes, close_status;
static ssize_t written;
static int test_close(int fd)
{
    if (fd != 47 || ++closes != 1)
        abort();
    return close_status;
}

#define tc_log(...) ((void)0)
#define open(...) 47
#define close(fd) test_close(fd)
#define write(...) written
#define lseek(fd, off, whence) ((off_t)0)
#define read_to_safe_mem(...) NULL
#define free_safe_mem(p) free(p)
#define rounddown(n, alignment) ((n) / (alignment) * (alignment))
#include "header-write.inc"

int main(void)
{
    unsigned char header[512] = {0};
    const ssize_t results[] = {-1, 0, 1, 511, 512};
    for (int backup = 0; backup <= 1; backup++) {
        for (size_t i = 0; i < sizeof(results) / sizeof(results[0]); i++) {
            for (close_status = -1; close_status <= 0; close_status++) {
                written = results[i];
                closes = 0;
                int status = write_to_disk("fixture", backup ? -131072 : 0,
                    sizeof(header), header, sizeof(header));
                if (closes != 1 || (status == 0) != (written == 512 && !close_status))
                    return EXIT_FAILURE;
            }
        }
    }
    return EXIT_SUCCESS;
}
