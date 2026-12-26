"""Uses the library from Python: finds a number of this very process, sees it change, and changes it.

    python scan.py path/to/libmat_c.so
"""

import ctypes as c
import os
import sys


class Condition(c.Structure):
    _fields_ = [
        ("name", c.c_char_p),
        ("value", c.c_char_p),
        ("max", c.c_char_p),
        ("type_name", c.c_char_p),
        ("fields", c.c_char_p),
        ("tolerance", c.c_double),
        ("ignore_case", c.c_bool),
        ("first", c.c_bool),
    ]


class Hit(c.Structure):
    _fields_ = [
        ("at", c.c_uint64),
        ("value_type", c.c_int32),
        ("size", c.c_size_t),
        ("held", c.POINTER(c.c_uint8)),
        ("now", c.POINTER(c.c_uint8)),
    ]


class Hits(c.Structure):
    _fields_ = [("items", c.POINTER(Hit)), ("len", c.c_size_t), ("owner", c.c_void_p)]


mat = c.CDLL(os.path.abspath(sys.argv[1]))
mat.mat_last_error.restype = c.c_char_p
mat.mat_version.restype = c.c_char_p
mat.mat_scan_count.restype = c.c_uint64
mat.mat_scan_count.argtypes = [c.c_void_p]
mat.mat_write.argtypes = [c.c_void_p, c.c_uint64, c.c_void_p, c.c_size_t]
mat.mat_scan_start.argtypes = [c.c_void_p, c.c_void_p, c.POINTER(Condition), c.c_void_p]
mat.mat_scan_filter.argtypes = mat.mat_scan_start.argtypes
mat.mat_scan_page.argtypes = [c.c_void_p, c.c_void_p, c.c_uint64, c.c_size_t, c.c_void_p]
for free in (mat.mat_hits_free, mat.mat_session_free, mat.mat_target_free):
    free.argtypes = [c.c_void_p]
    free.restype = None


def ok(status):
    if status != 0:
        raise RuntimeError(mat.mat_last_error().decode())


health = c.c_int32(20261226)
me, session = c.c_void_p(), c.c_void_p()
ok(mat.mat_open_process(os.getpid(), c.byref(me)))
ok(mat.mat_session_temporary(c.byref(session)))
ok(mat.mat_scan_start(session, me, Condition(b"eq", b"20261226", type_name=b"i32"), None))
print(mat.mat_scan_count(session), "candidates")
health.value -= 5
ok(mat.mat_scan_filter(session, me, Condition(b"delta", b"-5"), None))

hits = c.POINTER(Hits)()
ok(mat.mat_scan_page(session, me, 0, 100, c.byref(hits)))
found = [hits.contents.items[i].at for i in range(hits.contents.len)]
mat.mat_hits_free(hits)
assert c.addressof(health) in found, found

new = c.c_int32(500)
ok(mat.mat_write(me, c.addressof(health), c.byref(new), c.sizeof(new)))
assert health.value == 500
mat.mat_session_free(session)
mat.mat_target_free(me)
print("mat", mat.mat_version().decode(), "works from Python")
