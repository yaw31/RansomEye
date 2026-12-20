"""Read-only Windows security-descriptor inspection. Never adjusts token or ACLs."""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import os

READ_CONTROL = 0x00020000
FILE_READ_ATTRIBUTES = 0x80
REPARSE_POINT = 0x400
FILE_GENERIC_READ = 0x120089
FILE_GENERIC_WRITE = 0x120116
FILE_GENERIC_EXECUTE = 0x1200a0
FILE_ALL_ACCESS = 0x1f01ff


class GenericMapping(C.Structure):
    _fields_ = [(name, W.DWORD) for name in ('read', 'write', 'execute', 'all')]


class AclSize(C.Structure):
    _fields_ = [(name, W.DWORD) for name in ('count', 'used', 'free')]


class FileInfo(C.Structure):
    _fields_ = [('attributes', W.DWORD), ('creation', W.FILETIME), ('access', W.FILETIME),
                ('write', W.FILETIME), ('volume', W.DWORD), ('size_high', W.DWORD),
                ('size_low', W.DWORD), ('links', W.DWORD), ('index_high', W.DWORD), ('index_low', W.DWORD)]


class WindowsAccess:
    def __init__(self):
        if os.name != 'nt':
            raise OSError('Windows security APIs are required')
        self.kernel = C.WinDLL('kernel32', use_last_error=True)
        self.advapi = C.WinDLL('advapi32', use_last_error=True)
        self.token = None
        p = C.c_void_p
        self._bind(self.kernel, 'GetCurrentProcess', [], W.HANDLE)
        self._bind(self.kernel, 'GetCurrentThread', [], W.HANDLE)
        self._bind(self.kernel, 'CloseHandle', [W.HANDLE], W.BOOL)
        self._bind(self.kernel, 'LocalFree', [p], p)
        self._bind(self.kernel, 'GetDriveTypeW', [W.LPCWSTR], W.UINT)
        self._bind(self.kernel, 'CreateFileW', [W.LPCWSTR, W.DWORD, W.DWORD, p, W.DWORD, W.DWORD, W.HANDLE], W.HANDLE)
        self._bind(self.kernel, 'GetFileInformationByHandle', [W.HANDLE, C.POINTER(FileInfo)], W.BOOL)
        self._bind(self.kernel, 'GetFinalPathNameByHandleW', [W.HANDLE, W.LPWSTR, W.DWORD, W.DWORD], W.DWORD)
        self._bind(self.advapi, 'OpenProcessToken', [W.HANDLE, W.DWORD, C.POINTER(W.HANDLE)], W.BOOL)
        self._bind(self.advapi, 'OpenThreadToken', [W.HANDLE, W.DWORD, W.BOOL, C.POINTER(W.HANDLE)], W.BOOL)
        self._bind(self.advapi, 'DuplicateToken', [W.HANDLE, C.c_int, C.POINTER(W.HANDLE)], W.BOOL)
        self._bind(self.advapi, 'GetTokenInformation', [W.HANDLE, C.c_int, p, W.DWORD, C.POINTER(W.DWORD)], W.BOOL)
        self._bind(self.advapi, 'ConvertSidToStringSidW', [p, C.POINTER(p)], W.BOOL)
        self._bind(self.advapi, 'GetSecurityInfo', [W.HANDLE, C.c_int, W.DWORD, C.POINTER(p), C.POINTER(p), C.POINTER(p), C.POINTER(p), C.POINTER(p)], W.DWORD)
        self._bind(self.advapi, 'ConvertSecurityDescriptorToStringSecurityDescriptorW', [p, W.DWORD, W.DWORD, C.POINTER(p), C.POINTER(W.DWORD)], W.BOOL)
        self._bind(self.advapi, 'GetAclInformation', [p, p, W.DWORD, C.c_int], W.BOOL)
        self._bind(self.advapi, 'GetAce', [p, W.DWORD, C.POINTER(p)], W.BOOL)
        self._bind(self.advapi, 'IsValidSid', [p], W.BOOL)
        self._bind(self.advapi, 'AccessCheck', [p, W.HANDLE, W.DWORD, C.POINTER(GenericMapping), p, C.POINTER(W.DWORD), C.POINTER(W.DWORD), C.POINTER(W.BOOL)], W.BOOL)

    @staticmethod
    def _bind(lib, name, args, result):
        function = getattr(lib, name)
        function.argtypes = args
        function.restype = result

    @staticmethod
    def _check(ok):
        if not ok:
            raise C.WinError(C.get_last_error())

    def __enter__(self):
        original = W.HANDLE()
        origin = 'thread'
        if not self.advapi.OpenThreadToken(self.kernel.GetCurrentThread(), 0x000a, True, C.byref(original)):
            if C.get_last_error() != 1008:  # ERROR_NO_TOKEN; never fall back after access denial.
                raise C.WinError(C.get_last_error())
            origin = 'process'
            self._check(self.advapi.OpenProcessToken(self.kernel.GetCurrentProcess(), 0x000a, C.byref(original)))
        duplicate = W.HANDLE()
        try:
            self._check(self.advapi.DuplicateToken(original, 2, C.byref(duplicate)))
        finally:
            self.kernel.CloseHandle(original)
        self.token = duplicate
        try:
            user = self._token_info(1)  # TOKEN_USER begins with SID_AND_ATTRIBUTES.
            user_sid = self._sid(C.c_void_p.from_buffer(user).value)
            elevation = self._token_info(20)
            self.identity = {'user_sid': user_sid, 'token_source': origin,
                             'elevated': bool(W.DWORD.from_buffer(elevation).value),
                             'token_changed': False}
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *args):
        if self.token:
            self.kernel.CloseHandle(self.token)
            self.token = None

    def _token_info(self, kind):
        size = W.DWORD()
        self.advapi.GetTokenInformation(self.token, kind, None, 0, C.byref(size))
        if not 0 < size.value <= 65536:
            raise OSError('Unavailable or oversized token information')
        buf = C.create_string_buffer(size.value)
        self._check(self.advapi.GetTokenInformation(self.token, kind, buf, size, C.byref(size)))
        return buf

    def _sid(self, sid):
        self._check(self.advapi.IsValidSid(sid))
        text = C.c_void_p()
        self._check(self.advapi.ConvertSidToStringSidW(sid, C.byref(text)))
        try:
            return C.wstring_at(text)
        finally:
            self.kernel.LocalFree(text)

    def drive_type(self, root):
        return int(self.kernel.GetDriveTypeW(str(root)))

    def _aces(self, dacl):
        if not dacl:
            return None
        info = AclSize()
        self._check(self.advapi.GetAclInformation(dacl, C.byref(info), C.sizeof(info), 2))
        if info.count > 1024:
            raise OSError('DACL exceeds preflight ACE bound')
        rows = []
        for i in range(info.count):
            ace = C.c_void_p()
            self._check(self.advapi.GetAce(dacl, i, C.byref(ace)))
            head = C.string_at(ace, 4)
            kind, flags = head[:2]
            size = int.from_bytes(head[2:], 'little')
            row = {'type': kind, 'flags': flags}
            if kind in (0, 1):  # Ordinary allow/deny ACE. Other forms need review.
                if size < 16:
                    raise OSError('Invalid ordinary ACE size')
                raw = C.string_at(ace, size)
                if 8 + 8 + 4 * raw[9] > size:
                    raise OSError('Invalid ACE SID size')
                row.update(mask=int.from_bytes(raw[4:8], 'little'), sid=self._sid(ace.value + 8))
            rows.append(row)
        return rows

    def _maximum_access(self, descriptor):
        mapping = GenericMapping(FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS)
        size = W.DWORD(65536)
        privileges = C.create_string_buffer(size.value)
        granted, access = W.DWORD(), W.BOOL()
        self._check(self.advapi.AccessCheck(descriptor, self.token, 0x02000000, C.byref(mapping),
                                         privileges, C.byref(size), C.byref(granted), C.byref(access)))
        return int(granted.value) if access.value else 0

    def inspect(self, path):
        # Existing metadata only; no data read/write, privilege adjustment or ACL mutation.
        handle = self.kernel.CreateFileW(str(path), READ_CONTROL | FILE_READ_ATTRIBUTES, 7, None,
                                         3, 0x02000000 | 0x00200000, None)
        if handle == C.c_void_p(-1).value:
            raise C.WinError(C.get_last_error())
        descriptor = C.c_void_p()
        try:
            info = FileInfo()
            self._check(self.kernel.GetFileInformationByHandle(handle, C.byref(info)))
            if info.attributes & REPARSE_POINT:
                raise ValueError('Reparse point refused on opened metadata handle')
            resolved = C.create_unicode_buffer(32768)
            n = self.kernel.GetFinalPathNameByHandleW(handle, resolved, len(resolved), 0)
            if not 0 < n < len(resolved):
                raise OSError('Final path unavailable')
            final = resolved.value.removeprefix('\\\\?\\')
            if os.path.normcase(final) != os.path.normcase(str(path)):
                raise ValueError('Opened metadata path differs from requested path')
            owner, group, dacl = C.c_void_p(), C.c_void_p(), C.c_void_p()
            code = self.advapi.GetSecurityInfo(handle, 1, 7, C.byref(owner), C.byref(group), C.byref(dacl), None, C.byref(descriptor))
            if code:
                raise C.WinError(code)
            sddl = C.c_void_p()
            self._check(self.advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, 7, C.byref(sddl), None))
            try:
                value = C.wstring_at(sddl)
            finally:
                self.kernel.LocalFree(sddl)
            return {'owner_sid': self._sid(owner), 'sddl': value,
                    'sddl_sha256': hashlib.sha256(value.encode('utf-8')).hexdigest(),
                    'dacl': self._aces(dacl), 'effective_dacl_mask': self._maximum_access(descriptor),
                    'attributes': int(info.attributes), 'links': int(info.links),
                    'file_id': (int(info.index_high) << 32) | int(info.index_low),
                    'volume_serial': int(info.volume), 'final_path': final}
        finally:
            if descriptor:
                self.kernel.LocalFree(descriptor)
            self.kernel.CloseHandle(handle)
