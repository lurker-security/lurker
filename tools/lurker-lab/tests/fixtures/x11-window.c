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
    const char *mode = argc == 3 ? argv[1] : "ordinary";
    const char *marker_path;
    if (argc == 1) {
        const char *home = getenv("HOME");
        if (!home || snprintf(default_marker, sizeof(default_marker), "%s/ordinary-close.txt", home) >= (int)sizeof(default_marker)) return 64;
        marker_path = default_marker;
    } else marker_path = argv[2];
    Display *display = XOpenDisplay(NULL);
    if (!display) return 2;
    int form = !strcmp(mode, "form");
    int create = form || !strncmp(mode, "create-", 7);
    int manage = !strncmp(mode, "manage-", 7);
    Window window = XCreateSimpleWindow(display, DefaultRootWindow(display), 0, 0,
                                       create || manage ? 1340 : 640, create || manage ? 860 : 480, 0, 0, create || manage ? 0xffffff : 0x123456);
    XStoreName(display, window, "Lurker");
    unsigned long pid = (unsigned long)getpid() + (!strcmp(mode, "wrong-pid") ? 1 : 0);
    XChangeProperty(display, window, XInternAtom(display, "_NET_WM_PID", False), XA_CARDINAL, 32,
                     PropModeReplace, (unsigned char *)&pid, 1);
    Atom deletion = XInternAtom(display, "WM_DELETE_WINDOW", False);
    Atom ping = XInternAtom(display, "_NET_WM_PING", False);
    Atom protocols[] = {ping, deletion};
    XSetWMProtocols(display, window, protocols, !strcmp(mode, "no-close") ? 1 : 2);
    XSelectInput(display, window, ExposureMask | StructureNotifyMask);
    XMapWindow(display, window);
    Atom clipboard = XInternAtom(display, "CLIPBOARD", False);
    Atom utf8 = XInternAtom(display, "UTF8_STRING", False);
    if (form) XSetSelectionOwner(display, clipboard, window, CurrentTime);
    XFlush(display);
    for (;;) {
        XEvent event;
        XNextEvent(display, &event);
        if (form && event.type == SelectionRequest) {
            XSelectionRequestEvent *request = &event.xselectionrequest;
            XEvent reply = {0};
            reply.xselection.type = SelectionNotify;
            reply.xselection.requestor = request->requestor;
            reply.xselection.selection = request->selection;
            reply.xselection.target = request->target;
            reply.xselection.time = request->time;
            if (request->target == utf8 && request->selection == clipboard) {
                reply.xselection.property = request->property;
                XChangeProperty(display, request->requestor, request->property, utf8, 8,
                                PropModeReplace, (unsigned char *)"private-field", 13);
            }
            XSendEvent(display, request->requestor, False, NoEventMask, &reply);
            XFlush(display);
        }
        if (event.type == Expose) {
            GC context = XCreateGC(display, window, 0, NULL);
            XSetForeground(display, context, 0x002244);
            XFillRectangle(display, window, context, 20, 20, 100, 100);
            if (create) {
                if (strcmp(mode, "create-blank")) {
                    XSetForeground(display, context, !strcmp(mode, "create-matches") ? 0xd82038 : 0xeeeeee);
                    XFillRectangle(display, window, context, 1032, 772, 128, 32);
                }
                if (!strcmp(mode, "create-matches") || !strcmp(mode, "create-mismatch")) {
                    XSetForeground(display, context, !strcmp(mode, "create-matches") ? 0x159950 : 0xd82038);
                    XFillRectangle(display, window, context, 1100, 720, 48, 10);
                }
                if (!strcmp(mode, "create-dark")) {
                    XSetForeground(display, context, 0x222222);
                    XFillRectangle(display, window, context, 1000, 10, 6, 6);
                }
            }
            if (manage) {
                XSetForeground(display, context, 0xd82038);
                XFillRectangle(display, window, context, 15, 154, 2, 10);
                if (!strncmp(mode, "manage-empty", 12)) {
                    XSetForeground(display, context, 0xeeeeee);
                    XFillRectangle(display, window, context, 412, 174, 12, 18);
                    XSetForeground(display, context, 0xffffff);
                    XFillRectangle(display, window, context, 412, 174, 12, 5);
                    if (strcmp(mode, "manage-empty-unavailable")) {
                        XSetForeground(display, context, !strcmp(mode, "manage-empty-enabled") ? 0xd82038 : 0xeeeeee);
                        XFillRectangle(display, window, context, 986, 798, 6, 16);
                    }
                } else {
                    XSetForeground(display, context, 0xd82038);
                    XFillRectangle(display, window, context, 412, 174, 12, 18);
                    XSetForeground(display, context, !strcmp(mode, "manage-readonly") ? 0xe0aa10 : 0x159950);
                    int netbsd_expanded = !strcmp(mode, "manage-netbsd-expanded");
                    if (netbsd_expanded) XFillRectangle(display, window, context, 1094, 172, 5, 5);
                    else XFillRectangle(display, window, context, 1094, 166, 8, 8);
                    if (netbsd_expanded || !strcmp(mode, "manage-expanded")) {
                        XSetForeground(display, context, 0xd82038);
                        XFillRectangle(display, window, context, 1008, 234, 6, 16);
                    }
                    if (!strcmp(mode, "manage-two-rows")) {
                        XSetForeground(display, context, 0xd82038);
                        XFillRectangle(display, window, context, 412, 236, 12, 18);
                    }
                }
            }
            XFreeGC(display, context);
            XFlush(display);
        }
        if (event.type == ClientMessage && event.xclient.data.l[0] == (long)ping) {
            event.xclient.window = DefaultRootWindow(display);
            if (!strcmp(mode, "wrong-ping")) event.xclient.data.l[2]++;
            XSendEvent(display, event.xclient.window, False, SubstructureNotifyMask, &event);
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
