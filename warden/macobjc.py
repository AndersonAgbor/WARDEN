"""Minimal Objective-C bridge for macOS pasteboard and frontmost-application access.

Why this exists
---------------
Shelling out to ``pbpaste`` costs ~37 ms per invocation (dyld has to load AppKit
every time). A 400 ms poll loop built on that burns ~7% of a core and blocks the
caller. Calling ``NSPasteboard`` in-process reduces a poll to a few microseconds,
because ``changeCount`` is a cheap integer property and we only read the actual
string when it changes.

Safety
------
``ctypes`` + ``objc_msgSend`` is unforgiving: a wrong ``argtypes`` kills the
process. Every call site here sets ``argtypes``/``restype`` immediately before
invoking, and :func:`available` is probed once so callers can fall back to the
``pbpaste`` backend if the bridge cannot be established. Nothing in this module
raises: on any failure it reports "unavailable" and the caller degrades.

SRS refs: FR-CB-02, FR-CB-03, FR-CB-05, NFR-P-12, PC-02, PC-03.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import logging
import sys

log = logging.getLogger("warden.macobjc")

#: NSPasteboardTypeString
NS_PASTEBOARD_TYPE_STRING = b"public.utf8-plain-text"

_APPKIT = "/System/Library/Frameworks/AppKit.framework/AppKit"


class ObjC:
    """Thin, defensive wrapper over the handful of AppKit calls we need."""

    def __init__(self) -> None:
        self.ok = False
        self.reason = "not initialised"
        self._c = ctypes
        self._objc = None
        self._msg = None
        self.NSPasteboard = None
        self.NSString = None
        self.NSWorkspace = None
        if sys.platform != "darwin":
            self.reason = "not macOS"
            return
        try:
            self._init()
            self.ok = True
            self.reason = "ok"
        except Exception as exc:  # noqa: BLE001 - must never propagate
            self.ok = False
            self.reason = f"{type(exc).__name__}: {exc}"
            log.warning("Objective-C bridge unavailable (%s); falling back", self.reason)

    # ------------------------------------------------------------------ #
    def _init(self) -> None:
        c = ctypes
        lib = ctypes.util.find_library("objc") or "/usr/lib/libobjc.A.dylib"
        objc = c.cdll.LoadLibrary(lib)
        # AppKit must be loaded for its classes to register with the runtime.
        c.cdll.LoadLibrary(_APPKIT)

        objc.objc_getClass.restype = c.c_void_p
        objc.objc_getClass.argtypes = [c.c_char_p]
        objc.sel_registerName.restype = c.c_void_p
        objc.sel_registerName.argtypes = [c.c_char_p]

        self._objc = objc
        self._msg = objc.objc_msgSend

        self.NSPasteboard = objc.objc_getClass(b"NSPasteboard")
        self.NSString = objc.objc_getClass(b"NSString")
        self.NSWorkspace = objc.objc_getClass(b"NSWorkspace")
        if not self.NSPasteboard or not self.NSString:
            raise RuntimeError("AppKit classes not found")

    # ------------------------------------------------------------------ #
    # objc_msgSend shims - argtypes are set on EVERY call.
    # ------------------------------------------------------------------ #
    def _sel(self, name: bytes):
        return self._objc.sel_registerName(name)

    def _ptr(self, obj, name: bytes):
        c = self._c
        m = self._msg
        m.restype = c.c_void_p
        m.argtypes = [c.c_void_p, c.c_void_p]
        return m(obj, self._sel(name))

    def _ptr_arg(self, obj, name: bytes, arg):
        c = self._c
        m = self._msg
        m.restype = c.c_void_p
        m.argtypes = [c.c_void_p, c.c_void_p, c.c_void_p]
        return m(obj, self._sel(name), arg)

    def _str_arg(self, obj, name: bytes, s: bytes):
        c = self._c
        m = self._msg
        m.restype = c.c_void_p
        m.argtypes = [c.c_void_p, c.c_void_p, c.c_char_p]
        return m(obj, self._sel(name), s)

    def _long(self, obj, name: bytes) -> int:
        c = self._c
        m = self._msg
        m.restype = c.c_long
        m.argtypes = [c.c_void_p, c.c_void_p]
        return int(m(obj, self._sel(name)))

    def _nsstring_to_str(self, ns) -> str:
        if not ns:
            return ""
        c = self._c
        m = self._msg
        m.restype = c.c_char_p
        m.argtypes = [c.c_void_p, c.c_void_p]
        raw = m(ns, self._sel(b"UTF8String"))
        if not raw:
            return ""
        try:
            return raw.decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return ""

    def _nsstring_from_bytes(self, value: bytes):
        alloc = self._ptr(self.NSString, b"alloc")
        return self._str_arg(alloc, b"initWithUTF8String:", value)

    # ------------------------------------------------------------------ #
    # Public surface
    # ------------------------------------------------------------------ #
    def pasteboard(self):
        return self._ptr(self.NSPasteboard, b"generalPasteboard")

    def change_count(self) -> int:
        """Cheap poll target: an integer that increments on every pasteboard write."""
        return self._long(self.pasteboard(), b"changeCount")

    def string(self, limit: int | None = None) -> str:
        """Read the plain-text representation, or "" when the type is absent.

        ``stringForType:`` returns nil for an unrepresented type, which is
        exactly the "is there text here?" test we need — so this doubles as the
        type pre-check required by FR-CB-03 without a separate round trip.

        NOTE: do not replace this with ``availableTypeFromArray:``. That
        selector takes an NSArray; handing it an NSString raises an
        Objective-C exception that ``ctypes`` cannot catch and that aborts the
        process. Only the selectors exercised by the self-test are safe here.
        """
        pb = self.pasteboard()
        t = self._nsstring_from_bytes(NS_PASTEBOARD_TYPE_STRING)
        s = self._ptr_arg(pb, b"stringForType:", t)
        text = self._nsstring_to_str(s)
        if limit is not None and len(text) > limit:
            return text[:limit]
        return text

    def frontmost_app(self) -> str:
        """Localised name of the frontmost application, or "" (FR-CB-07)."""
        ws = self._ptr(self.NSWorkspace, b"sharedWorkspace")
        if not ws:
            return ""
        app = self._ptr(ws, b"frontmostApplication")
        if not app:
            return ""
        name = self._ptr(app, b"localizedName")
        return self._nsstring_to_str(name)

    def frontmost_bundle_id(self) -> str:
        ws = self._ptr(self.NSWorkspace, b"sharedWorkspace")
        if not ws:
            return ""
        app = self._ptr(ws, b"frontmostApplication")
        if not app:
            return ""
        bid = self._ptr(app, b"bundleIdentifier")
        return self._nsstring_to_str(bid)


_BRIDGE: ObjC | None = None


def bridge() -> ObjC:
    """Process-wide singleton; probed once, reused for the agent's lifetime."""
    global _BRIDGE
    if _BRIDGE is None:
        _BRIDGE = ObjC()
    return _BRIDGE


def available() -> bool:
    return bridge().ok
