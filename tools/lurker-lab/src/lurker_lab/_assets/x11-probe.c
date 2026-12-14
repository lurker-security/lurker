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
        if (XFetchName(display, children[i], &name) && name && !strcmp(name, "Lurker")
                && owner(display, children[i], pid)) {
            *found = children[i];
            (*matches)++;
        }
        if (name) XFree(name);
        find_window(display, children[i], pid, found, matches, visited, depth + 1);
    }
    if (children) XFree(children);
}

static unsigned char component(unsigned long value, unsigned long mask) {
    if (!mask) return 0;
    while (!(mask & 1)) { mask >>= 1; value >>= 1; }
    return (unsigned char)((value & mask) * 255 / mask);
}

typedef struct { unsigned int red, green, neutral, white; } ColorCounts;

static int colors(Display *display, Window window, int x, int y, unsigned int width,
                  unsigned int height, ColorCounts *counts) {
    memset(counts, 0, sizeof(*counts));
    XImage *image = XGetImage(display, window, x, y, width, height, AllPlanes, ZPixmap);
    if (!image || xerror) { if (image) XDestroyImage(image); return 0; }
    for (unsigned int row = 0; row < height; row++) {
        for (unsigned int column = 0; column < width; column++) {
            unsigned long pixel = XGetPixel(image, column, row);
            int r = component(pixel, image->red_mask), g = component(pixel, image->green_mask);
            int b = component(pixel, image->blue_mask);
            if (r >= 100 && r - g >= 32 && r - b >= 16) counts->red++;
            if (g >= 65 && g - r >= 15 && g - b >= 5) counts->green++;
            if (abs(r - g) <= 12 && abs(g - b) <= 12) counts->neutral++;
            if (r >= 245 && g >= 245 && b >= 245) counts->white++;
        }
    }
    XDestroyImage(image);
    return !xerror;
}

typedef struct { int light, enabled, disabled; const char *confirmation; } CreateState;

static int linux_create_state(Display *display, Window window, XWindowAttributes *attributes, CreateState *state) {
    *state = (CreateState){0, 0, 0, "unrecognized"};
    if (attributes->visual->class != TrueColor || attributes->width != 1340 || attributes->height != 860) return 0;
    ColorCounts palette, button, indicator;
    /* Fixed Linux, light-theme, 100% layout. These rectangles exclude editable
       text. In particular the confirmation input reserves its rightmost 68px. */
    if (!colors(display, window, 1000, 10, 6, 6, &palette)
            || !colors(display, window, 1040, 780, 6, 16, &button)
            || !colors(display, window, 1096, 716, 56, 20, &indicator)) return 0;
    state->light = palette.white == 36;
    state->enabled = button.red >= 90;
    state->disabled = button.neutral >= 90 && button.white < 12;
    if (indicator.red >= 8 && indicator.green == 0) state->confirmation = "mismatch";
    else if (indicator.green >= 8 && indicator.red == 0) state->confirmation = "matches";
    else if (indicator.green == 0 && indicator.red == 0) state->confirmation = "empty";
    return state->light && (state->enabled != state->disabled) && strcmp(state->confirmation, "unrecognized");
}

typedef struct { int light, selected, lock_enabled; const char *volume, *unlock; } ManageState;
typedef enum { MANAGE_DEFAULT, MANAGE_NETBSD, MANAGE_OPENBSD } ManageLayout;

static int manage_view_state(Display *display, Window window, XWindowAttributes *attributes, ManageState *state, ManageLayout layout) {
    *state = (ManageState){0, 0, 0, "unrecognized", "unavailable"};
    if (attributes->visual->class != TrueColor || attributes->width != 1340 || attributes->height != 860) return 0;
    ColorCounts palette, selected, icon, rw, second, lock, background, unlock;
    if (!colors(display, window, 1000, 10, 6, 6, &palette)
            || !colors(display, window, 15, 154, 3, 10, &selected)) return 0;
    state->light = palette.white == 36;
    state->selected = selected.red >= 20;
    if (!state->light || !state->selected) return 0;
    /* Fixed noneditable row icons, badge, and lock-button fill. The empty
       tile's exact white/neutral counts also bind the top scroll position. */
    int offset = 0;
    if (!colors(display, window, 412, 174, 12, 18, &icon)) return 0;
    if (layout == MANAGE_NETBSD && icon.white != 60 && icon.red == 0
            && !colors(display, window, 412, 176, 12, 18, &icon)) return 0;
    if (layout == MANAGE_OPENBSD && icon.white != 60 && icon.red < 32) {
        /* The mirrored-array switch adds a row to the OpenBSD file form. */
        offset = -69;
        if (!colors(display, window, 412, 174 + offset, 12, 18, &icon)) return 0;
    }
    if (!colors(display, window, 1094, 166 + offset, 8, 8, &rw)
            || !colors(display, window, 412, 236 + offset, 12, 18, &second)
            || !colors(display, window, 1008, 234 + offset, 6, 16, &lock)
            || !colors(display, window, 1000, 220 + offset, 6, 16, &background)) return 0;
    if (second.red != 0) return 0;
    /* NetBSD's expanded writable row can put the badge six pixels lower. */
    if (layout == MANAGE_NETBSD && rw.green < 20 && icon.red >= 32 && lock.red >= 90 && lock.neutral < 90
            && !colors(display, window, 1094, 172, 8, 8, &rw)) return 0;
    if (icon.neutral == 216 && icon.white == 60 && rw.green == 0 && lock.red == 0) {
        state->volume = "empty";
        if (layout == MANAGE_OPENBSD && offset == 0) return 1;
        /* Read this fill only in the empty top-position profile. The same
           coordinates can belong to an editable field in another layout. */
        int unlock_y = layout == MANAGE_DEFAULT ? 798 : 780;
        if (!colors(display, window, 986, unlock_y, 6, 16, &unlock)) return 0;
        if (unlock.red >= 90 && unlock.neutral < 90) state->unlock = "enabled";
        else if (unlock.neutral >= 90 && unlock.white < 12) state->unlock = "disabled";
    } else if (icon.red >= 32 && rw.green >= 20) {
        if (lock.red >= 90 && lock.neutral < 90) {
            state->volume = "one-rw-expanded";
            state->lock_enabled = 1;
        } else if (lock.white == 96 && background.white == 96) state->volume = "one-rw-collapsed";
    }
    return strcmp(state->volume, "unrecognized") != 0;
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
    int create_state = !strcmp(argv[1], "linux-create-state");
    int netbsd_manage = !strcmp(argv[1], "netbsd-manage-state");
    int openbsd_manage = !strcmp(argv[1], "openbsd-manage-state");
    int manage_state = !strcmp(argv[1], "linux-manage-state") || netbsd_manage || openbsd_manage;
    ManageLayout layout = netbsd_manage ? MANAGE_NETBSD : openbsd_manage ? MANAGE_OPENBSD : MANAGE_DEFAULT;
    if ((!ready && !close_window && !identity && !ping && !selection && !create_state && !manage_state)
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
    CreateState state = {0, 0, 0, "unrecognized"};
    ManageState manage = {0, 0, 0, "unrecognized", "unavailable"};
    int completed = create_state ? linux_create_state(display, window, &attributes, &state)
        : manage_state ? manage_view_state(display, window, &attributes, &manage, layout)
        : selection ? selection_matches(display, window)
        : identity ? 1 : protocol(display, window, ping);
    printf("{\"found\":true,\"pid\":%lu,\"window\":\"0x%lx\",\"visible\":true,"
           "\"width\":%d,\"height\":%d,\"completed\":%s", pid, window, attributes.width,
           attributes.height, completed && !xerror ? "true" : "false");
    if (create_state) printf(",\"controls\":{\"light_palette\":%s,\"create_enabled\":%s,\"create_disabled\":%s,\"confirmation\":\"%s\"}",
                             state.light ? "true" : "false", state.enabled ? "true" : "false",
                             state.disabled ? "true" : "false", state.confirmation);
    if (manage_state) printf(",\"controls\":{\"light_palette\":%s,\"manage_selected\":%s,\"volume_state\":\"%s\",\"unlock_state\":\"%s\",\"lock_enabled\":%s}",
                             manage.light ? "true" : "false", manage.selected ? "true" : "false", manage.volume,
                             manage.unlock, manage.lock_enabled ? "true" : "false");
    puts("}");
    XCloseDisplay(display);
    return completed && !xerror ? 0 : 1;
}
