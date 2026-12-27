# Copyright 2026 Vouch Protocol Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Files only their owner can change, on Windows.

File modes such as 0o600 do nothing on Windows. What decides who may open a
file there is its access list (a DACL): a list of entries, each naming a user
or group (by its SID, a string like ``S-1-5-21-...``) and what it may do.

:func:`create` makes a new file whose access list names the current user
alone, and does not take entries from the folder. :func:`problem` reads the
access list and owner of an open file and says why someone else could change
it, or returns None.

A folder is judged the same way, by who can add or delete files in it:
:func:`folder_problem` reads it, and :func:`create_folder` makes one for the
current user alone.

The reading of an access list is plain Python over its bytes, so it is tested
on every platform. Only the calls into Windows itself need Windows.
"""

import os
import struct
from typing import Iterable, List, Optional, Tuple

#: LocalSystem and the Administrators group. They can take any file anyway,
#: the same as root on Linux.
SYSTEM = 'S-1-5-18'
ADMINISTRATORS = 'S-1-5-32-544'
#: "Owner rights": an entry that applies to whoever owns the file.
OWNER_RIGHTS = 'S-1-3-4'

_ACCESS_ALLOWED = 0
_ACCESS_DENIED_TYPES = (1, 6, 10, 12)
#: The entry applies only to files created inside a folder, not to this file.
_INHERIT_ONLY = 0x08

#: Any of these lets the holder change, replace, delete or re-permission the file.
WRITE_RIGHTS = (
    0x0002  # FILE_WRITE_DATA
    | 0x0004  # FILE_APPEND_DATA
    | 0x0010  # FILE_WRITE_EA
    | 0x0040  # FILE_DELETE_CHILD
    | 0x0100  # FILE_WRITE_ATTRIBUTES
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x02000000  # MAXIMUM_ALLOWED
    | 0x10000000  # GENERIC_ALL
    | 0x40000000  # GENERIC_WRITE
)
#: On a folder, any of these lets the holder add or delete files in it, delete
#: the folder, or give themselves the right to.
FOLDER_RIGHTS = (
    0x0002  # FILE_ADD_FILE
    | 0x0040  # FILE_DELETE_CHILD
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x02000000  # MAXIMUM_ALLOWED
    | 0x10000000  # GENERIC_ALL
    | 0x40000000  # GENERIC_WRITE
)
#: FILE_ALL_ACCESS, what the owner gets.
ALL_ACCESS = 0x001F01FF


def sid_string(data: bytes) -> str:
    """Turn a binary SID into its ``S-1-...`` form."""
    if len(data) < 8:
        raise ValueError('a SID is at least 8 bytes')
    revision, count = data[0], data[1]
    if len(data) < 8 + 4 * count:
        raise ValueError('a SID is shorter than its count of parts')
    authority = int.from_bytes(data[2:8], 'big')
    parts = struct.unpack_from('<%dI' % count, data, 8)
    return '-'.join(['S', str(revision), str(authority)] + [str(part) for part in parts])


def acl_entries(acl: bytes) -> List[Tuple[int, int, int, str]]:
    """
    Read an access list into (type, flags, rights, SID) entries.

    Raises ValueError for bytes that are not a whole access list.
    """
    if len(acl) < 8:
        raise ValueError('an access list is at least 8 bytes')
    size, count = struct.unpack_from('<HH', acl, 2)
    if size > len(acl) or size < 8:
        raise ValueError('the access list is cut off')
    entries = []
    offset = 8
    for _ in range(count):
        if offset + 4 > size:
            raise ValueError('an access list entry is cut off')
        kind, flags, length = struct.unpack_from('<BBH', acl, offset)
        if length < 4 or offset + length > size:
            raise ValueError('an access list entry has a bad length')
        start, end = offset + 4, offset + length
        body = acl[start:end]
        # Allowed (0) and denied (1) entries: rights, then the SID.
        if kind in (_ACCESS_ALLOWED, 1):
            if len(body) < 12:
                raise ValueError('an access list entry is too short for its SID')
            (rights,) = struct.unpack_from('<I', body, 0)
            entries.append((kind, flags, rights, sid_string(body[4:])))
        else:
            entries.append((kind, flags, 0, ''))
        offset += length
    return entries


def judge(
    owner: str, acl: Optional[bytes], trusted: Iterable[str], rights: int = WRITE_RIGHTS
) -> Optional[str]:
    """
    Say why someone outside ``trusted`` could change a file, or return None.

    ``owner`` is the file owner's SID and ``acl`` its access list, None when the
    file has none (then anyone may do anything). The owner can always rewrite the
    access list, so it has to be trusted too. An entry this code cannot read
    counts against the file. ``rights`` are the ones only ``trusted`` may hold:
    :data:`WRITE_RIGHTS` for a file, :data:`FOLDER_RIGHTS` for a folder.
    """
    allowed = set(trusted)
    if owner not in allowed:
        return f'it is owned by {owner}'
    if acl is None:
        return 'it has no access list, so everyone can change it'
    try:
        entries = acl_entries(acl)
    except ValueError as exc:
        return f'its access list cannot be read ({exc})'
    allowed.add(OWNER_RIGHTS)
    others = []
    for kind, flags, granted, sid in entries:
        if kind in _ACCESS_DENIED_TYPES or flags & _INHERIT_ONLY:
            continue
        if kind != _ACCESS_ALLOWED:
            return f'its access list has an entry of a kind this check does not read ({kind})'
        if granted & rights and sid not in allowed:
            others.append(sid)
    if others:
        return 'other users or groups can change it: ' + ', '.join(sorted(set(others)))
    return None


def folder_fix(folder: str, user: str, owner: str, acl: Optional[bytes]) -> str:
    """
    Return the ``icacls`` commands that leave ``folder`` to ``user`` alone.

    They name users by SID, so they work in Command Prompt and PowerShell.
    ``owner`` and ``acl`` are what the folder has now: an owner this check does
    not trust is replaced first, and each other user or group is removed.
    """
    trusted = (user, SYSTEM, ADMINISTRATORS, OWNER_RIGHTS)
    try:
        entries = acl_entries(acl) if acl is not None else []
    except ValueError:
        entries = []
    others = sorted(
        {
            sid
            for kind, _, granted, sid in entries
            if kind == _ACCESS_ALLOWED and granted & FOLDER_RIGHTS and sid not in trusted
        }
    )
    command = f'icacls "{folder}" /inheritance:r /grant:r "*{user}:(OI)(CI)F"'
    if others:
        command += ' /remove:g ' + ' '.join(f'"*{sid}"' for sid in others)
    if owner not in trusted:
        command = f'icacls "{folder}" /setowner "*{user}" (as an administrator), then {command}'
    return command


if os.name == 'nt':  # pragma: no cover - the calls into Windows itself
    import ctypes
    from ctypes import wintypes
    import msvcrt

    _advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    _kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ('nLength', wintypes.DWORD),
            ('lpSecurityDescriptor', ctypes.c_void_p),
            ('bInheritHandle', wintypes.BOOL),
        ]

    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_SecurityAttributes),
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateDirectoryW.restype = wintypes.BOOL
    _kernel32.CreateDirectoryW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(_SecurityAttributes),
    ]
    _kernel32.MoveFileExW.restype = wintypes.BOOL
    _kernel32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL
    _advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL
    _advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetLengthSid.restype = wintypes.DWORD
    _advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
    _advapi32.IsValidSid.restype = wintypes.BOOL
    _advapi32.IsValidSid.argtypes = [ctypes.c_void_p]
    _advapi32.GetSecurityInfo.restype = wintypes.DWORD
    _advapi32.GetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _convert_sddl = _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
    _convert_sddl.restype = wintypes.BOOL
    _convert_sddl.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]

    _TOKEN_QUERY = 0x0008
    _TOKEN_USER = 1
    _SE_FILE_OBJECT = 1
    _OWNER_SECURITY_INFORMATION = 0x1
    _DACL_SECURITY_INFORMATION = 0x4
    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _FILE_SHARE_READ = 0x1
    _FILE_SHARE_WRITE = 0x2
    _FILE_SHARE_DELETE = 0x4
    _READ_CONTROL = 0x00020000
    _OPEN_EXISTING = 3
    #: Needed to open a folder rather than a file.
    _FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    _CREATE_NEW = 1
    _FILE_ATTRIBUTE_NORMAL = 0x80
    _ERROR_FILE_EXISTS = 80
    _ERROR_ALREADY_EXISTS = 183
    _MOVEFILE_REPLACE_EXISTING = 0x1
    _MOVEFILE_WRITE_THROUGH = 0x8
    _INVALID_HANDLE = wintypes.HANDLE(-1).value

    def _sid_at(pointer: int) -> str:
        if not pointer or not _advapi32.IsValidSid(pointer):
            raise OSError('Windows returned no valid SID')
        return sid_string(ctypes.string_at(pointer, _advapi32.GetLengthSid(pointer)))

    def current_user() -> str:
        """Return the SID of the user this process runs as."""
        token = wintypes.HANDLE()
        if not _advapi32.OpenProcessToken(
            _kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            needed = wintypes.DWORD()
            _advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(needed))
            buffer = ctypes.create_string_buffer(needed.value)
            if not _advapi32.GetTokenInformation(
                token, _TOKEN_USER, buffer, needed, ctypes.byref(needed)
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            # TOKEN_USER starts with a pointer to the SID, inside the same buffer.
            return _sid_at(ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0])
        finally:
            _kernel32.CloseHandle(token)

    def trusted() -> Tuple[str, ...]:
        """Who may own and change an owner-only file: this user, SYSTEM, Administrators."""
        return (current_user(), SYSTEM, ADMINISTRATORS)

    def create(path: str) -> int:
        """
        Create ``path`` with an access list for the current user alone; return a fd.

        Raises FileExistsError when it is already there. The access list is set as
        the file is made, so there is no moment when someone else could open it.
        The new file is checked afterwards too: a file system without access
        lists (FAT, for example) would make a file anyone can change.
        """
        # P: do not take entries from the folder. FA: all access.
        sddl = f'D:P(A;;FA;;;{current_user()})'
        descriptor = ctypes.c_void_p()
        if not _convert_sddl(sddl, 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
            handle = _kernel32.CreateFileW(
                path,
                _GENERIC_READ | _GENERIC_WRITE,
                _FILE_SHARE_READ | _FILE_SHARE_WRITE,
                ctypes.byref(attributes),
                _CREATE_NEW,
                _FILE_ATTRIBUTE_NORMAL,
                None,
            )
            error = ctypes.get_last_error()
        finally:
            _kernel32.LocalFree(descriptor)
        if handle in (None, _INVALID_HANDLE):
            if error in (_ERROR_FILE_EXISTS, _ERROR_ALREADY_EXISTS):
                raise FileExistsError(error, 'the file already exists', path)
            raise ctypes.WinError(error)
        try:
            fd = msvcrt.open_osfhandle(handle, 0)
        except OSError:
            _kernel32.CloseHandle(handle)
            raise
        try:
            reason = problem(fd)
            if reason is not None:
                raise PermissionError(f'cannot make {path} owner-only: {reason}')
        except BaseException:
            os.close(fd)
            os.remove(path)
            raise
        return fd

    def _owner_and_acl(handle: int) -> Tuple[str, Optional[bytes]]:
        """Return the owner's SID and the access list of an open file or folder."""
        owner = ctypes.c_void_p()
        acl = ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        error = _advapi32.GetSecurityInfo(
            handle,
            _SE_FILE_OBJECT,
            _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
            ctypes.byref(owner),
            None,
            ctypes.byref(acl),
            None,
            ctypes.byref(descriptor),
        )
        if error:
            raise ctypes.WinError(error)
        try:
            acl_bytes = None
            if acl.value:
                (size,) = struct.unpack_from('<H', ctypes.string_at(acl.value, 4), 2)
                acl_bytes = ctypes.string_at(acl.value, size)
            return _sid_at(owner.value), acl_bytes
        finally:
            _kernel32.LocalFree(descriptor)

    def problem(fd: int) -> Optional[str]:
        """Say why someone other than this user could change the open file, or None."""
        try:
            owner, acl = _owner_and_acl(msvcrt.get_osfhandle(fd))
        except OSError as exc:
            return f'its access list cannot be read ({exc})'
        return judge(owner, acl, trusted())

    def _folder_security(path: str) -> Tuple[str, Optional[bytes]]:
        handle = _kernel32.CreateFileW(
            path,
            _READ_CONTROL,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        if handle in (None, _INVALID_HANDLE):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return _owner_and_acl(handle)
        finally:
            _kernel32.CloseHandle(handle)

    def folder_problem(path: str) -> Optional[Tuple[str, str]]:
        """
        Say why someone other than this user could add or delete files in ``path``.

        Returns the reason and the commands that fix it, or None. Raises OSError
        when the folder cannot be read.
        """
        owner, acl = _folder_security(path)
        reason = judge(owner, acl, trusted(), FOLDER_RIGHTS)
        if reason is None:
            return None
        return reason, folder_fix(path, current_user(), owner, acl)

    def folder_entries(path: str) -> List[Tuple[int, int, int, str]]:
        """Return the access list entries of a folder, for tests."""
        return acl_entries(_folder_security(path)[1])

    def create_folder(path: str) -> None:
        """
        Create the folder ``path`` for the current user alone.

        Files made in it later get the same access list. Raises FileExistsError
        when it is already there.
        """
        # OICI: files and folders inside take this entry too.
        sddl = f'D:P(A;OICI;FA;;;{current_user()})'
        descriptor = ctypes.c_void_p()
        if not _convert_sddl(sddl, 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
            made = _kernel32.CreateDirectoryW(path, ctypes.byref(attributes))
            error = ctypes.get_last_error()
        finally:
            _kernel32.LocalFree(descriptor)
        if not made:
            if error == _ERROR_ALREADY_EXISTS:
                raise FileExistsError(error, 'the folder already exists', path)
            raise ctypes.WinError(error)

    def entries(fd: int) -> List[Tuple[int, int, int, str]]:
        """Return the access list entries of an open file, for tests."""
        acl = ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        error = _advapi32.GetSecurityInfo(
            msvcrt.get_osfhandle(fd),
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION,
            None,
            None,
            ctypes.byref(acl),
            None,
            ctypes.byref(descriptor),
        )
        if error:
            raise ctypes.WinError(error)
        try:
            (size,) = struct.unpack_from('<H', ctypes.string_at(acl.value, 4), 2)
            return acl_entries(ctypes.string_at(acl.value, size))
        finally:
            _kernel32.LocalFree(descriptor)

    def replace(source: str, target: str) -> None:
        """Put ``source`` in place of ``target``, on disk before this returns."""
        if not _kernel32.MoveFileExW(
            source, target, _MOVEFILE_REPLACE_EXISTING | _MOVEFILE_WRITE_THROUGH
        ):
            raise ctypes.WinError(ctypes.get_last_error())
