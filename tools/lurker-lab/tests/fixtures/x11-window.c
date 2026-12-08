#define _POSIX_C_SOURCE 200809L
#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) return 64;
    Display *display = XOpenDisplay(NULL);
    if (!display) return 2;
    Window window = XCreateSimpleWindow(display, DefaultRootWindow(display), 0, 0, 640, 480, 0, 0, 0x123456);
    XStoreName(display, window, "Lurker");
    unsigned long pid = (unsigned long)getpid() + (!strcmp(argv[1], "wrong-pid") ? 1 : 0);
    XChangeProperty(display, window, XInternAtom(display, "_NET_WM_PID", False), XA_CARDINAL, 32,
                     PropModeReplace, (unsigned char *)&pid, 1);
    Atom deletion = XInternAtom(display, "WM_DELETE_WINDOW", False);
    if (strcmp(argv[1], "no-close")) XSetWMProtocols(display, window, &deletion, 1);
    XSelectInput(display, window, ExposureMask | StructureNotifyMask);
    XMapWindow(display, window);
    XFlush(display);
    for (;;) {
        XEvent event;
        XNextEvent(display, &event);
        if (event.type == Expose) {
            GC context = XCreateGC(display, window, 0, NULL);
            XSetForeground(display, context, 0x002244);
            XFillRectangle(display, window, context, 20, 20, 100, 100);
            XFreeGC(display, context);
            XFlush(display);
        }
        if (event.type == ClientMessage && event.xclient.message_type == XInternAtom(display, "WM_PROTOCOLS", False)
                && event.xclient.format == 32 && event.xclient.data.l[0] == (long)deletion) {
            FILE *marker = fopen(argv[2], "wx");
            if (!marker) return 3;
            fputs("WM_DELETE_WINDOW\n", marker);
            fclose(marker);
            XDestroyWindow(display, window);
            XCloseDisplay(display);
            return 0;
        }
    }
}
