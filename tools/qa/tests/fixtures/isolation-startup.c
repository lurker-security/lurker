/* An inert, name-independent ELF boundary for native isolation controls. */
#include <unistd.h>

int main(void)
{
    static const char message[] = "native isolation startup control\n";
    return write(STDOUT_FILENO, message, sizeof(message) - 1) == sizeof(message) - 1 ? 0 : 1;
}
