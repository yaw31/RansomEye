"""Read files without preventing ordinary Windows renames or deletions."""

import functools
import os
from pathlib import Path


@functools.cache
def _windows_api():
    """kernel32's CreateFileW and CloseHandle, set up once (D-091: once per read was a measurable cost)."""
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    close_handle = kernel.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL
    return create_file, close_handle, wintypes.HANDLE(-1).value


def open_shared_reader(file_path):
    """Return an owned binary reader; use it as a context manager.

    Windows handles allow concurrent read, write and delete access (including
    rename). This does not provide an atomic snapshot of concurrent writes.
    """
    path = Path(file_path)
    if os.name != "nt":
        return path.open("rb")

    import ctypes
    import msvcrt

    create_file, close_handle, invalid = _windows_api()
    generic_read = 0x80000000
    share_read_write_delete = 0x1 | 0x2 | 0x4
    open_existing = 3
    file_attribute_normal = 0x80
    handle = create_file(
        str(path), generic_read, share_read_write_delete, None,
        open_existing, file_attribute_normal, None,
    )
    if handle == invalid:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        # On success the descriptor takes ownership of the Windows handle.
        descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        close_handle(handle)
        raise
    try:
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise
