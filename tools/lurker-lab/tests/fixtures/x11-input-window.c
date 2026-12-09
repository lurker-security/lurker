/* Component control only: compare private typed bytes without saving them. */
#define _POSIX_C_SOURCE 200809L
#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    char expected[4097], typed[4097];
    size_t length = fread(expected, 1, sizeof(expected), stdin), used = 0;
    if (ferror(stdin) || !length || length >= sizeof(expected)) return 64;
    Display *display = XOpenDisplay(NULL);
    if (!display) return 2;
    Window window = XCreateSimpleWindow(display, DefaultRootWindow(display), 0, 0, 640, 480, 0, 0, 0x123456);
    XStoreName(display, window, "Lurker");
    unsigned long pid = (unsigned long)getpid();
    XChangeProperty(display, window, XInternAtom(display, "_NET_WM_PID", False), XA_CARDINAL, 32,
                    PropModeReplace, (unsigned char *)&pid, 1);
    Atom deletion = XInternAtom(display, "WM_DELETE_WINDOW", False);
    XSetWMProtocols(display, window, &deletion, 1);
    XSelectInput(display, window, KeyPressMask | ButtonPressMask | StructureNotifyMask);
    XMapWindow(display, window); XFlush(display);
    int clicks = 0, click_x = -1, click_y = -1, native = 1, overflow = 0;
    for (;;) {
        XEvent event; XNextEvent(display, &event);
        if (event.type == KeyPress) {
            char text[32]; KeySym symbol;
            int count = XLookupString(&event.xkey, text, sizeof(text), &symbol, NULL);
            if (event.xkey.send_event) native = 0;
            if (count < 0 || used + (size_t)count > sizeof(typed)) overflow = 1;
            else { memcpy(typed + used, text, (size_t)count); used += (size_t)count; }
        }
        if (event.type == ButtonPress) {
            if (event.xbutton.send_event) native = 0;
            if (event.xbutton.button == 1) { clicks++; click_x = event.xbutton.x; click_y = event.xbutton.y; }
        }
        if (event.type == ClientMessage && event.xclient.message_type == XInternAtom(display, "WM_PROTOCOLS", False)
                && event.xclient.format == 32 && event.xclient.data.l[0] == (long)deletion) {
            int match = !overflow && used == length && !memcmp(expected, typed, length);
            int descriptor = open(argv[1], O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
            if (descriptor < 0) return 3;
            FILE *output = fdopen(descriptor, "w");
            if (!output) { close(descriptor); return 3; }
            fprintf(output, "{\"typed_match\":%s,\"native_input\":%s,\"clicks\":%d,\"click_x\":%d,\"click_y\":%d}\n",
                    match ? "true" : "false", native ? "true" : "false", clicks, click_x, click_y);
            if (fclose(output)) return 3;
            XDestroyWindow(display, window); XCloseDisplay(display); return 0;
        }
    }
}
