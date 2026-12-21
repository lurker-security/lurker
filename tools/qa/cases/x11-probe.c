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
#include <sys/stat.h>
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

/* S09 uses a private Xvfb without a window manager. Reject overlays and
   child windows before reading the pixels of the original form. */
static int only_visible_child(Display *display, Window parent, Window expected) {
    Window root, ancestor, *children = NULL;
    unsigned int count = 0;
    int valid = XQueryTree(display, parent, &root, &ancestor, &children, &count) && count <= 4096;
    int found = 0;
    for (unsigned int i = 0; valid && i < count; i++) {
        XWindowAttributes attributes;
        valid = XGetWindowAttributes(display, children[i], &attributes);
        if (valid && attributes.class == InputOutput && attributes.map_state == IsViewable) {
            valid = children[i] == expected;
            found = 1;
        }
    }
    if (children) XFree(children);
    return valid && found == (expected != None);
}

/* S10 can offer one fixed private file on the form's authenticated display.
   Never accept a pathname from the caller or print a selection. */
static int drag_event(Display *display, Window window, Window sender, const char *name,
                      long version, long data, long action) {
    XEvent event = {.xclient = {.type = ClientMessage}};
    event.xclient.window = window;
    event.xclient.message_type = XInternAtom(display, name, False);
    event.xclient.format = 32;
    event.xclient.data.l[0] = (long)sender;
    event.xclient.data.l[1] = version;
    event.xclient.data.l[2] = data;
    event.xclient.data.l[4] = action;
    return XSendEvent(display, window, False, NoEventMask, &event);
}

static int drop_sample(Display *display, Window window, const char *expected) {
    char id[32], path[4096], uri[4160];
    struct stat folder, sample;
    Window focus;
    int revert;
    snprintf(id, sizeof(id), "0x%lx", window);
    XGetInputFocus(display, &focus, &revert);
    if (focus != window || strcmp(expected, id) || !getcwd(path, sizeof(path))
            || !only_visible_child(display, DefaultRootWindow(display), window)
            || !only_visible_child(display, window, None) || xerror) return 0;
    char *end = strrchr(path, '/');
    if (!end || strcmp(end, "/display") || strspn(path,
            "/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != strlen(path)) return 0;
    *end = '\0';
    if (lstat("../payload", &folder) || !S_ISDIR(folder.st_mode)
            || folder.st_uid != getuid() || (folder.st_mode & 07777) != 0700
            || lstat("../payload/qa-sample", &sample) || !S_ISREG(sample.st_mode)
            || sample.st_uid != getuid() || (sample.st_mode & 07777) != 0600 || sample.st_nlink != 1) return 0;
    int size = snprintf(uri, sizeof(uri), "file://%s/payload/qa-sample\r\n", path);
    if (size <= 0 || size >= (int)sizeof(uri)) return 0;

    Atom selection = XInternAtom(display, "XdndSelection", False);
    Atom type = XInternAtom(display, "text/uri-list", False);
    Atom action = XInternAtom(display, "XdndActionPrivate", False);
    Atom status = XInternAtom(display, "XdndStatus", False);
    Atom finished = XInternAtom(display, "XdndFinished", False);
    Window sender = XCreateSimpleWindow(display, DefaultRootWindow(display), 0, 0, 1, 1, 0, 0, 0);
    if (XGetSelectionOwner(display, selection) != None) return 0;
    XSetSelectionOwner(display, selection, sender, CurrentTime);
    if (XGetSelectionOwner(display, selection) != sender
            || !drag_event(display, window, sender, "XdndEnter", 5L << 24, type, 0)
            || !drag_event(display, window, sender, "XdndPosition", 0, (600L << 16) | 330L, action)) return 0;
    int supplied = 0, accepted = 0, sent = 0;
    struct pollfd fd = {ConnectionNumber(display), POLLIN, 0};
    for (int i = 0; i < 60 && !xerror; i++) {
        if (!XPending(display) && poll(&fd, 1, 50) <= 0) continue;
        if (!XPending(display)) continue;
        XEvent event;
        XNextEvent(display, &event);
        if (event.type == SelectionRequest) {
            XSelectionRequestEvent *r = &event.xselectionrequest;
            if (supplied || r->requestor != window || r->selection != selection
                    || r->target != type || r->property != selection) return 0;
            XChangeProperty(display, window, selection, type, 8, PropModeReplace, (unsigned char *)uri, size);
            XEvent reply = {.xselection = {.type = SelectionNotify}};
            reply.xselection.selection = reply.xselection.property = selection;
            reply.xselection.target = type;
            reply.xselection.requestor = window;
            reply.xselection.time = r->time;
            if (!XSendEvent(display, window, False, NoEventMask, &reply)) return 0;
            supplied = 1;
        } else if (event.type == ClientMessage && event.xclient.window == sender
                && event.xclient.format == 32 && event.xclient.data.l[0] == (long)window) {
            if (!(event.xclient.data.l[1] & 1)) return 0;
            if (event.xclient.message_type == finished) return sent;
            if (event.xclient.message_type == status) accepted = 1;
        }
        if (accepted && supplied && !sent) {
            if (!drag_event(display, window, sender, "XdndDrop", 0, CurrentTime, 0)) return 0;
            sent = 1;
        }
    }
    return 0;
}

static int write_form(Display *display, Window window, const XWindowAttributes *attributes, const char *expected) {
    enum { WIDTH = 1160, HEIGHT = 820 };
    char id[32];
    snprintf(id, sizeof(id), "0x%lx", window);
    XImage *image = NULL;
    if (attributes && !strcmp(expected, id) && attributes->width == WIDTH && attributes->height == HEIGHT
            && (attributes->depth == 24 || attributes->depth == 32) && attributes->visual->class == TrueColor
            && only_visible_child(display, DefaultRootWindow(display), window)
            && only_visible_child(display, window, None) && !xerror)
        image = XGetImage(display, window, 0, 0, WIDTH, HEIGHT, AllPlanes, ZPixmap);
    XUngrabServer(display);
    XSync(display, False);
    if (!image) return 0;
    int valid = !xerror && image->red_mask == 0xff0000 && image->green_mask == 0xff00 && image->blue_mask == 0xff;
    for (int y = 0; valid && y < HEIGHT; y++) {
        unsigned char row[WIDTH * 3];
        for (int x = 0; x < WIDTH; x++) {
            unsigned long pixel = XGetPixel(image, x, y);
            row[x * 3] = (unsigned char)(pixel >> 16);
            row[x * 3 + 1] = (unsigned char)(pixel >> 8);
            row[x * 3 + 2] = (unsigned char)pixel;
        }
        valid = fwrite(row, 1, sizeof(row), stdout) == sizeof(row);
    }
    XDestroyImage(image);
    return valid && fflush(stdout) == 0;
}

int main(int argc, char **argv) {
    if (argc < 2 || argc > 4) return 64;
    int ready = !strcmp(argv[1], "ready"), close_window = !strcmp(argv[1], "close");
    int identity = !strcmp(argv[1], "identity"), ping = !strcmp(argv[1], "ping");
    int selection = !strcmp(argv[1], "selection-matches"), capture = !strcmp(argv[1], "capture-window");
    int drop = !strcmp(argv[1], "drop-sample");
    if ((!ready && !close_window && !identity && !ping && !selection && !capture && !drop)
            || argc != (ready ? 2 : (capture || drop) ? 4 : 3)) return 64;
    unsigned long pid = 0;
    if (!ready) {
        char *end = NULL;
        errno = 0;
        pid = strtoul(argv[2], &end, 10);
        if (errno || !*argv[2] || *end || pid <= 1 || pid > 2147483647UL) return 64;
    }
    if (capture || drop) {
        const char *name = getenv("DISPLAY"), *authority = getenv("XAUTHORITY");
        struct stat local, supplied;
        if (!name || name[0] != ':' || strlen(name) != 4 || strspn(name + 1, "0123456789") != 3
                || !authority || lstat("Xauthority", &local) || lstat(authority, &supplied)
                || !S_ISREG(local.st_mode) || local.st_uid != getuid() || (local.st_mode & 077)
                || local.st_dev != supplied.st_dev || local.st_ino != supplied.st_ino) return 64;
    }
    Display *display = XOpenDisplay(NULL);
    if (!display) { if (!capture) puts("{\"ready\":false}"); return 2; }
    XSetErrorHandler(on_error);
    if (ready) { puts("{\"ready\":true}"); XCloseDisplay(display); return 0; }
    Window window = None;
    unsigned int matches = 0, visited = 0;
    /* Do not let another X client change the window between checks and capture. */
    if (capture) XGrabServer(display);
    find_window(display, DefaultRootWindow(display), pid, &window, &matches, &visited, 0);
    XWindowAttributes attributes;
    int valid = matches == 1 && visited <= 4096 && !xerror
        && XGetWindowAttributes(display, window, &attributes) && attributes.map_state == IsViewable;
    if (capture) {
        int ok = write_form(display, window, valid ? &attributes : NULL, argv[3]);
        XCloseDisplay(display);
        return ok ? 0 : 2;
    }
    if (!valid) { puts("{\"found\":false}"); XCloseDisplay(display); return 2; }
    int completed = drop ? attributes.width == 1160 && attributes.height == 820 && drop_sample(display, window, argv[3])
        : selection ? selection_matches(display, window)
        : identity ? 1 : protocol(display, window, ping);
    printf("{\"found\":true,\"pid\":%lu,\"window\":\"0x%lx\",\"visible\":true,"
           "\"width\":%d,\"height\":%d,\"completed\":%s", pid, window, attributes.width,
           attributes.height, completed && !xerror ? "true" : "false");
    puts("}");
    XCloseDisplay(display);
    return completed && !xerror ? 0 : 1;
}
