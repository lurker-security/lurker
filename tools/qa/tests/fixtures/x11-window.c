#define _POSIX_C_SOURCE 200809L
#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <X11/keysym.h>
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
    int drop = !strcmp(mode, "drop"), received = 0;
    Atom drag = XInternAtom(display, "XdndSelection", False);
    Atom uri = XInternAtom(display, "text/uri-list", False);
    int form = drop || !strcmp(mode, "form") || !strcmp(mode, "blank-form");
    Window window = XCreateSimpleWindow(display, DefaultRootWindow(display), 0, 0,
                                       form ? 1160 : 640, form ? 820 : 480, 0, 0, 0);
    XStoreName(display, window, "Lurker");
    unsigned long pid = (unsigned long)getpid() + (!strcmp(mode, "wrong-pid") ? 1 : 0);
    XChangeProperty(display, window, XInternAtom(display, "_NET_WM_PID", False), XA_CARDINAL, 32,
                     PropModeReplace, (unsigned char *)&pid, 1);
    Atom deletion = XInternAtom(display, "WM_DELETE_WINDOW", False);
    Atom ping = XInternAtom(display, "_NET_WM_PING", False);
    Atom protocols[] = {ping, deletion};
    XSetWMProtocols(display, window, protocols, !strcmp(mode, "no-close") ? 1 : 2);
    XSelectInput(display, window, StructureNotifyMask | KeyPressMask);
    XMapWindow(display, window);
    if (drop) XSetInputFocus(display, window, RevertToParent, CurrentTime);
    if (!strcmp(mode, "form")) {
        GC brush = XCreateGC(display, window, 0, NULL);
        XSetForeground(display, brush, 0x1234ab);
        XFillRectangle(display, window, brush, 0, 0, 580, 410);
        XFreeGC(display, brush);
    }
    Atom clipboard = XInternAtom(display, "CLIPBOARD", False);
    Atom utf8 = XInternAtom(display, "UTF8_STRING", False);
    int selected = 0;
    XFlush(display);
    for (;;) {
        XEvent event;
        XNextEvent(display, &event);
        if (drop && event.type == ClientMessage && event.xclient.format == 32
                && event.xclient.message_type != XInternAtom(display, "WM_PROTOCOLS", False)) {
            Atom message = event.xclient.message_type;
            XEvent response = {.xclient = {.type = ClientMessage}};
            response.xclient.window = event.xclient.data.l[0];
            response.xclient.data.l[0] = window;
            response.xclient.data.l[1] = 1;
            response.xclient.format = 32;
            if (message == XInternAtom(display, "XdndPosition", False)) {
                response.xclient.message_type = XInternAtom(display, "XdndStatus", False);
                XConvertSelection(display, drag, uri, drag, window, CurrentTime);
            } else if (received && message == XInternAtom(display, "XdndDrop", False)) {
                response.xclient.message_type = XInternAtom(display, "XdndFinished", False);
            }
            if (response.xclient.message_type)
                XSendEvent(display, response.xclient.window, False, NoEventMask, &response);
        }
        if (drop && event.type == SelectionNotify && event.xselection.property == drag) {
            Atom type;
            int format;
            unsigned long count, remaining;
            unsigned char *data = NULL;
            if (XGetWindowProperty(display, window, drag, 0, 2048, True, uri, &type, &format,
                                   &count, &remaining, &data) || type != uri || format != 8 || remaining) return 4;
            FILE *marker = fopen(marker_path, "wx");
            if (!marker || fwrite(data, 1, count, marker) != count) return 5;
            fclose(marker);
            XFree(data);
            received = 1;
        }
        if (form && event.type == KeyPress && !event.xkey.send_event && (event.xkey.state & ControlMask)) {
            KeySym key = XLookupKeysym(&event.xkey, 0);
            if (key == XK_a) selected = 1;
            if (key == XK_c && selected) XSetSelectionOwner(display, clipboard, window, event.xkey.time);
        }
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
