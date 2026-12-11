"""Presses keys at the X server, as a keyboard would, so that system-wide grabs see them."""

import ctypes
import time


def press(display, *keysyms):
    x11, xtst = ctypes.CDLL("libX11.so.6"), ctypes.CDLL("libXtst.so.6")
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    xtst.XTestFakeKeyEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
    x11.XFlush.argtypes = x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
    handle = x11.XOpenDisplay(display.encode())
    codes = [x11.XKeysymToKeycode(handle, k) for k in keysyms]
    for code in codes:
        xtst.XTestFakeKeyEvent(handle, code, True, 0)
    for code in reversed(codes):
        xtst.XTestFakeKeyEvent(handle, code, False, 0)
    x11.XFlush(handle)
    time.sleep(0.2)
    x11.XCloseDisplay(handle)


def titles(display):
    """The titles of all windows on the display."""
    x11 = ctypes.CDLL("libX11.so.6")
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XDefaultRootWindow.argtypes = x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
    x11.XDefaultRootWindow.restype = ctypes.c_ulong
    x11.XQueryTree.argtypes = [ctypes.c_void_p, ctypes.c_ulong] + [ctypes.c_void_p] * 4
    x11.XFetchName.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_char_p)]
    x11.XFree.argtypes = [ctypes.c_void_p]
    handle = x11.XOpenDisplay(display.encode())
    found, pending = [], [x11.XDefaultRootWindow(handle)]
    while pending:
        window = pending.pop()
        name = ctypes.c_char_p()
        if x11.XFetchName(handle, window, ctypes.byref(name)) and name.value:
            found.append(name.value.decode(errors="replace"))
        root, parent, count = ctypes.c_ulong(), ctypes.c_ulong(), ctypes.c_uint()
        children = ctypes.POINTER(ctypes.c_ulong)()
        if x11.XQueryTree(handle, window, ctypes.byref(root), ctypes.byref(parent), ctypes.byref(children), ctypes.byref(count)):
            pending += [children[i] for i in range(count.value)]
            if count.value:
                x11.XFree(children)
    x11.XCloseDisplay(handle)
    return found
