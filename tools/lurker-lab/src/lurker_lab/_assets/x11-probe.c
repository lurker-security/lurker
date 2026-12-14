/* Check one owned Lurker window and its native event loop. */
#define _POSIX_C_SOURCE 200809L
#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef LURKER_TEST_TITLE
#define LURKER_TEST_TITLE "Lurker"
#endif

static int xerror;
static int on_error(Display *display, XErrorEvent *event) {
    (void)display;
    xerror = event->error_code;
    return 0;
}

static int owner(Display *display, Window window, unsigned long pid) {
    Atom type;
    int format;
    unsigned long count, remaining;
    unsigned char *data = NULL;
    Atom property = XInternAtom(display, "_NET_WM_PID", False);
    int status = XGetWindowProperty(display, window, property, 0, 1, False,
                                   XA_CARDINAL, &type, &format, &count, &remaining, &data);
    int valid = status == Success && type == XA_CARDINAL && format == 32 && count == 1
        && remaining == 0 && data && *(unsigned long *)data == pid;
    if (data) XFree(data);
    return valid;
}

static void find_window(Display *display, Window parent, unsigned long pid,
                        Window *found, unsigned int *matches, unsigned int *visited, int depth) {
    if (depth > 8 || *visited > 4096) return;
    Window root, ancestor, *children = NULL;
    unsigned int count = 0;
    if (!XQueryTree(display, parent, &root, &ancestor, &children, &count)) return;
    for (unsigned int i = 0; i < count && *visited <= 4096; i++) {
        char *name = NULL;
        (*visited)++;
        if (XFetchName(display, children[i], &name) && name && !strcmp(name, LURKER_TEST_TITLE)
                && owner(display, children[i], pid)) {
            *found = children[i];
            (*matches)++;
        }
        if (name) XFree(name);
        find_window(display, children[i], pid, found, matches, visited, depth + 1);
    }
    if (children) XFree(children);
}

static int protocol(Display *display, Window window, int ping) {
    Atom *protocols = NULL;
    int count = 0, supported = 0;
    Atom request = XInternAtom(display, ping ? "_NET_WM_PING" : "WM_DELETE_WINDOW", False);
    if (XGetWMProtocols(display, window, &protocols, &count)) {
        for (int i = 0; i < count; i++) if (protocols[i] == request) supported = 1;
    }
    if (protocols) XFree(protocols);
    if (!supported) return 0;
    XEvent event;
    memset(&event, 0, sizeof(event));
    event.xclient.type = ClientMessage;
    event.xclient.window = window;
    event.xclient.message_type = XInternAtom(display, "WM_PROTOCOLS", False);
    event.xclient.format = 32;
    event.xclient.data.l[0] = (long)request;
    Window root = DefaultRootWindow(display);
    if (ping) {
        /* winit echoes the request to the root window. Bind the reply to
           this observer process and the client window on our private Xvfb. */
        XSelectInput(display, root, SubstructureNotifyMask);
        event.xclient.data.l[1] = getpid();
        event.xclient.data.l[2] = (long)window;
    }
    if (!XSendEvent(display, window, False, NoEventMask, &event)) return 0;
    XSync(display, False);
    if (xerror || !ping) return !xerror;
    struct pollfd fd = {ConnectionNumber(display), POLLIN, 0};
    for (int i = 0; i < 60; i++) {
        if (!XPending(display) && poll(&fd, 1, 50) <= 0) continue;
        if (!XPending(display)) continue;
        XEvent reply;
        XNextEvent(display, &reply);
        if (reply.type == ClientMessage && reply.xclient.window == root
                && reply.xclient.message_type == event.xclient.message_type
                && reply.xclient.format == 32 && reply.xclient.data.l[0] == (long)request
                && reply.xclient.data.l[1] == getpid() && reply.xclient.data.l[2] == (long)window)
            return 1;
    }
    return 0;
}

/* S07 runs on an isolated, authenticated Xvfb. Compare a field selection
   against private stdin. Never print or persist either string. */
static int selection_matches(Display *display, Window window) {
    unsigned char expected[4097];
    size_t length = fread(expected, 1, sizeof(expected), stdin);
    if (length == 0 || length == sizeof(expected) || !feof(stdin) || ferror(stdin)) return 0;
    Window focus;
    int revert;
    XGetInputFocus(display, &focus, &revert);
    if (focus != window) return 0;
    Atom clipboard = XInternAtom(display, "CLIPBOARD", False);
    Atom utf8 = XInternAtom(display, "UTF8_STRING", False);
    Atom property = XInternAtom(display, "LURKER_TEST_SELECTION", False);
    Window receiver = XCreateSimpleWindow(display, DefaultRootWindow(display), 0, 0, 1, 1, 0, 0, 0);
    XConvertSelection(display, clipboard, utf8, property, receiver, CurrentTime);
    XFlush(display);
    struct pollfd fd = {ConnectionNumber(display), POLLIN, 0};
    for (int i = 0; i < 40; i++) {
        if (!XPending(display) && poll(&fd, 1, 50) <= 0) continue;
        if (!XPending(display)) continue;
        XEvent reply;
        XNextEvent(display, &reply);
        if (reply.type != SelectionNotify || reply.xselection.requestor != receiver) continue;
        if (reply.xselection.selection != clipboard || reply.xselection.target != utf8
                || reply.xselection.property != property) return 0;
        Atom type;
        int format;
        unsigned long count, remaining;
        unsigned char *data = NULL;
        int status = XGetWindowProperty(display, receiver, property, 0, 1024, True, utf8,
                                        &type, &format, &count, &remaining, &data);
        int valid = status == Success && type == utf8 && format == 8 && remaining == 0
            && count == length && data && !memcmp(data, expected, length);
        if (data) XFree(data);
        return valid;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) return 64;
    int ready = !strcmp(argv[1], "ready"), close_window = !strcmp(argv[1], "close");
    int identity = !strcmp(argv[1], "identity"), ping = !strcmp(argv[1], "ping");
    int selection = !strcmp(argv[1], "selection-matches");
    if ((!ready && !close_window && !identity && !ping && !selection)
            || argc != (ready ? 2 : 3)) return 64;
    unsigned long pid = 0;
    if (!ready) {
        char *end = NULL;
        errno = 0;
        pid = strtoul(argv[2], &end, 10);
        if (errno || !*argv[2] || *end || pid <= 1 || pid > 2147483647UL) return 64;
    }
    Display *display = XOpenDisplay(NULL);
    if (!display) { puts("{\"ready\":false}"); return 2; }
    XSetErrorHandler(on_error);
    if (ready) { puts("{\"ready\":true}"); XCloseDisplay(display); return 0; }
    Window window = None;
    unsigned int matches = 0, visited = 0;
    find_window(display, DefaultRootWindow(display), pid, &window, &matches, &visited, 0);
    XWindowAttributes attributes;
    int valid = matches == 1 && visited <= 4096 && !xerror
        && XGetWindowAttributes(display, window, &attributes) && attributes.map_state == IsViewable;
    if (!valid) { puts("{\"found\":false}"); XCloseDisplay(display); return 2; }
    int completed = selection ? selection_matches(display, window)
        : identity ? 1 : protocol(display, window, ping);
    printf("{\"found\":true,\"pid\":%lu,\"window\":\"0x%lx\",\"visible\":true,"
           "\"width\":%d,\"height\":%d,\"completed\":%s", pid, window, attributes.width,
           attributes.height, completed && !xerror ? "true" : "false");
    puts("}");
    XCloseDisplay(display);
    return completed && !xerror ? 0 : 1;
}
