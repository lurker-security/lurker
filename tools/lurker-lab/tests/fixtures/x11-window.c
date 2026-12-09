#define _POSIX_C_SOURCE 200809L
#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char default_marker[4096];
    if (argc != 1 && argc != 3) return 64;
    const char *mode = argc == 3 ? argv[1] : "normal";
    const char *marker_path;
    if (argc == 1) {
        const char *home = getenv("HOME");
        if (!home || snprintf(default_marker, sizeof(default_marker), "%s/ordinary-close.txt", home) >= (int)sizeof(default_marker)) return 64;
        marker_path = default_marker;
    } else marker_path = argv[2];
    Display *display = XOpenDisplay(NULL);
    if (!display) return 2;
    int create = !strncmp(mode, "create-", 7);
    Window window = XCreateSimpleWindow(display, DefaultRootWindow(display), 0, 0,
                                       create ? 1340 : 640, create ? 860 : 480, 0, 0, create ? 0xffffff : 0x123456);
    XStoreName(display, window, "Lurker");
    unsigned long pid = (unsigned long)getpid() + (!strcmp(mode, "wrong-pid") ? 1 : 0);
    XChangeProperty(display, window, XInternAtom(display, "_NET_WM_PID", False), XA_CARDINAL, 32,
                     PropModeReplace, (unsigned char *)&pid, 1);
    Atom deletion = XInternAtom(display, "WM_DELETE_WINDOW", False);
    if (strcmp(mode, "no-close")) XSetWMProtocols(display, window, &deletion, 1);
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
            if (create) {
                XSetForeground(display, context, !strcmp(mode, "create-matches") ? 0xd82038 : 0xeeeeee);
                XFillRectangle(display, window, context, 1032, 772, 128, 32);
                if (!strcmp(mode, "create-matches") || !strcmp(mode, "create-mismatch")) {
                    XSetForeground(display, context, !strcmp(mode, "create-matches") ? 0x159950 : 0xd82038);
                    XFillRectangle(display, window, context, 1100, 720, 48, 10);
                }
                if (!strcmp(mode, "create-dark")) {
                    XSetForeground(display, context, 0x222222);
                    XFillRectangle(display, window, context, 1000, 10, 6, 6);
                }
            }
            XFreeGC(display, context);
            XFlush(display);
        }
        if (event.type == ClientMessage && event.xclient.message_type == XInternAtom(display, "WM_PROTOCOLS", False)
                && event.xclient.format == 32 && event.xclient.data.l[0] == (long)deletion) {
            FILE *marker = fopen(marker_path, "wx");
            if (!marker) return 3;
            fputs("WM_DELETE_WINDOW\n", marker);
            fclose(marker);
            XDestroyWindow(display, window);
            XCloseDisplay(display);
            return 0;
        }
    }
}
