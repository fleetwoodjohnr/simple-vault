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
