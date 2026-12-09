/* Identify or read one owned Lurker window, or send its ordinary close event. */
#define _POSIX_C_SOURCE 200809L
#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <errno.h>
#include <fcntl.h>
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

static int snapshot(Display *display, Window window, XWindowAttributes *attributes, const char *path) {
    int width = attributes->width, height = attributes->height;
    if (attributes->visual->class != TrueColor || width < 300 || height < 300
            || width > 4096 || height > 4096 || (unsigned long)width * height * 3 > 32 * 1024 * 1024)
        return 0;
    XImage *image = XGetImage(display, window, 0, 0, (unsigned int)width, (unsigned int)height,
                              AllPlanes, ZPixmap);
    if (!image || xerror) { if (image) XDestroyImage(image); return 0; }
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) { XDestroyImage(image); return 0; }
    FILE *stream = fdopen(fd, "wb");
    if (!stream) { close(fd); XDestroyImage(image); return 0; }
    int valid = fprintf(stream, "P6\n%d %d\n255\n", width, height) > 0;
    for (int y = 0; y < height && valid; y++) {
        for (int x = 0; x < width; x++) {
            unsigned long pixel = XGetPixel(image, x, y);
            unsigned char rgb[] = {component(pixel, image->red_mask), component(pixel, image->green_mask),
                                   component(pixel, image->blue_mask)};
            if (fwrite(rgb, 1, 3, stream) != 3) { valid = 0; break; }
        }
    }
    if (fclose(stream)) valid = 0;
    XDestroyImage(image);
    return valid;
}

static int ordinary_close(Display *display, Window window) {
    Atom *protocols = NULL;
    int count = 0, supported = 0;
    Atom deletion = XInternAtom(display, "WM_DELETE_WINDOW", False);
    if (XGetWMProtocols(display, window, &protocols, &count)) {
        for (int i = 0; i < count; i++) if (protocols[i] == deletion) supported = 1;
    }
    if (protocols) XFree(protocols);
    if (!supported) return 0;
    XEvent event;
    memset(&event, 0, sizeof(event));
    event.xclient.type = ClientMessage;
    event.xclient.window = window;
    event.xclient.message_type = XInternAtom(display, "WM_PROTOCOLS", False);
    event.xclient.format = 32;
    event.xclient.data.l[0] = (long)deletion;
    event.xclient.data.l[1] = CurrentTime;
    int sent = XSendEvent(display, window, False, NoEventMask, &event);
    XSync(display, False);
    return sent && !xerror;
}

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3 && argc != 4) return 64;
    int ready = !strcmp(argv[1], "ready"), close_window = !strcmp(argv[1], "close");
    int identity = !strcmp(argv[1], "identity");
    if ((!ready && !close_window && !identity && strcmp(argv[1], "snapshot"))
            || (ready && argc != 2) || ((close_window || identity) && argc != 3)
            || (!ready && !close_window && !identity && argc != 4)) return 64;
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
    int completed = identity ? 1 : close_window ? ordinary_close(display, window)
        : snapshot(display, window, &attributes, argv[3]);
    printf("{\"found\":true,\"pid\":%lu,\"window\":\"0x%lx\",\"visible\":true,"
           "\"width\":%d,\"height\":%d,\"completed\":%s}\n", pid, window, attributes.width,
           attributes.height, completed && !xerror ? "true" : "false");
    XCloseDisplay(display);
    return completed && !xerror ? 0 : 1;
}
