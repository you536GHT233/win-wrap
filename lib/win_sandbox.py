r"""win_sandbox.py - Native Windows sandbox engine for arbitrary executables and Python code (modeled on Linux bwrap).

Zero external dependencies: built strictly on Python's standard `ctypes` library over
kernel32.dll, advapi32.dll, and userenv.dll; no Docker, no WSL, no virtual machines,
no pywin32, and no Administrator privileges required.

Supports Windows 10 and Windows 11 (x64) across Python 3.10-3.15 without Administrator
rights: uses Win32 Job Objects, zero-capability AppContainer profiles, explicit NTFS
DACLs, `WaitForSingleObject` + threaded stdio pipe pumps with `TerminateJobObject`, and
automatic user-owned `%LOCALAPPDATA%\win_wrap\py_mirror` fallback (plus temporary
`pyvenv.cfg` mirroring) when an interpreter root cannot be granted ACLs or runs under
`isolate_session=True` without default `ALL APPLICATION PACKAGES` read rights.

Never prints to stdout on module import (safe for MCP / JSON-RPC stdio channels) and
never raises unhandled exceptions to callers: failures return explicit stderr text
and standardized exit codes (`124` timeout, `125` sandbox unavailable, `126` non-Windows).

Supports:
- `run_process_windows`: General-purpose process isolation for any Windows executable.
- `run_python_windows`: Sandboxed execution of untrusted Python code (`-s -B -X utf8 -`).
- `run_python_core`: Drop-in adapter for `core.run_python`-style orchestrators.
- CLI (`wwrap` / `win-wrap` / `win-sandbox [OPTIONS] -- <command> [args...]`): bwrap-style command line.
- MCP server (`wwrap --mcp`): Model Context Protocol over stdio (JSON-RPC 2.0) exposing sandboxed Python and process tools.
"""
from __future__ import annotations

import atexit
import ctypes
import ntpath
import os
import sys
import threading
from ctypes import (Structure, byref, c_int32, c_int64, c_size_t, c_uint8, c_uint16, c_uint32, c_uint64, c_void_p, c_wchar_p,
                    sizeof)

__version__ = "0.1.2"

__all__ = ["__version__", "run_process_windows", "run_python_windows", "run_python_core", "cleanup_sandbox", "probe", "is_supported",
           "describe_limits", "cli_main", "SandboxError", "EXIT_TIMEOUT", "EXIT_SANDBOX", "EXIT_UNSUPPORTED"]

_IS_WINDOWS = sys.platform == "win32"
_MSVCRT = None
if _IS_WINDOWS:
    import msvcrt as _MSVCRT


def _fast_temp_dir() -> str:
    """Resolves the system temp directory using standard env vars without importing tempfile at module load."""
    for var in ("TMPDIR", "TEMP", "TMP"):
        val = os.environ.get(var)
        if val and os.path.isdir(val):
            return os.path.abspath(val)
    import tempfile
    return tempfile.gettempdir()


def _resolve_state_dir() -> str:
    """Returns a writable per-user directory for the persistent crash-recovery records.

    Prefers %LOCALAPPDATA%/win_wrap (created on demand) and falls back to the system temp directory when
    %LOCALAPPDATA% is unset or not writable. The module directory is never used: it can be read-only when the
    package is installed under Program Files, which would silently lose the records."""
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidate = os.path.join(local, "win_wrap")
        if os.path.isdir(candidate) and os.access(candidate, os.W_OK):
            return candidate
        try:
            os.makedirs(candidate, exist_ok=True)
            probe_path = os.path.join(candidate, f".wprobe_{os.getpid()}_{os.urandom(4).hex()}")
            fd = os.open(probe_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            os.unlink(probe_path)
            return candidate
        except OSError:
            pass
    return _fast_temp_dir()

# ============================= Constants =============================
EXIT_TIMEOUT = 124            # Wall-clock timeout exceeded; entire Job Object tree terminated (GNU timeout convention)
EXIT_SANDBOX = 125            # Failed to initialize/verify sandbox: fail-closed, target process never runs
EXIT_UNSUPPORTED = 126        # Non-Windows host OS

DEFAULT_TIMEOUT = 30
HARD_MAX_TIMEOUT = 120        # Matches standard orchestrator TIMEOUT_MAX default
DEFAULT_MEMORY_MB = 512
MIN_MEMORY_MB, HARD_MAX_MEMORY_MB = 64, 4096
DEFAULT_MAX_PROCESSES = 2     # Default 2 (main process + 1 child for venv launcher); configurable up to 64
ACTIVE_PROCESS_LIMIT = DEFAULT_MAX_PROCESSES   # Backward-compatible alias
MIN_MAX_PROCESSES, HARD_MAX_PROCESSES = 1, 64
CPU_GRACE_SECONDS = 2         # Job user-CPU limit = wall timeout + grace (safety net above wall timeout)
MAX_CAPTURE_BYTES = 2 * 1024 * 1024
PROFILE_NAME = "win_sandbox.v1"
ALL_APP_PACKAGES_SID = "S-1-15-2-1"          # ALL APPLICATION PACKAGES (readable by default in Program Files & System32)
_TEMP_DIR = _fast_temp_dir()
_TEMP_DIR_REAL = os.path.realpath(_TEMP_DIR) if _IS_WINDOWS else _TEMP_DIR
STATE_DIR = _resolve_state_dir()
GRANTED_RECORDS_FILE = os.path.join(STATE_DIR, ".winsbx_granted_records")
SESSIONS_RECORDS_FILE = os.path.join(STATE_DIR, ".winsbx_sessions_records")
RECORDS_LOCK_FILE = os.path.join(_TEMP_DIR, ".winsbx_records.lock")
ACTIVE_LOCK_FILE = os.path.join(_TEMP_DIR, ".winsbx_active.lock")
ACTIVE_RUNS_LOCK_FILE = ACTIVE_LOCK_FILE     # Backward-compatible alias

# JOBOBJECTINFOCLASS
JobObjectBasicAccountingInformation = 1
JobObjectBasicUIRestrictions = 4
JobObjectExtendedLimitInformation = 9
# JOBOBJECT_BASIC_LIMIT_INFORMATION.LimitFlags
JOB_OBJECT_LIMIT_JOB_TIME = 0x00000004
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_PRIORITY_CLASS = 0x00000020
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
BELOW_NORMAL_PRIORITY_CLASS = 0x00004000
# JOBOBJECT_BASIC_UI_RESTRICTIONS.UIRestrictionsClass
JOB_OBJECT_UILIMIT_HANDLES = 0x01
JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x02
JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x04
JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x08
JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x10
JOB_OBJECT_UILIMIT_GLOBALATOMS = 0x20
JOB_OBJECT_UILIMIT_DESKTOP = 0x40
JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x80
UI_RESTRICT_ALL = 0xFF
# CreateProcess & Process Query
CREATE_SUSPENDED = 0x00000004
CREATE_UNICODE_ENVIRONMENT = 0x00000400
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_NO_WINDOW = 0x08000000
STARTF_USESTDHANDLES = 0x00000100
HANDLE_FLAG_INHERIT = 0x00000001
PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
WAIT_OBJECT_0, WAIT_ABANDONED, WAIT_TIMEOUT, WAIT_FAILED = 0x0, 0x00000080, 0x102, 0xFFFFFFFF
STILL_ACTIVE = 259
ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_LOCK_VIOLATION = 33
ERROR_INVALID_PARAMETER = 87
ERROR_BROKEN_PIPE = 109
STATUS_DLL_NOT_FOUND = 0xC0000135
STATUS_DLL_INIT_FAILED = 0xC0000142
FILE_TYPE_DISK = 1
FILE_TYPE_PIPE = 3
# Filesystem ACLs & file locks
FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE = 0x00120089, 0x00120116, 0x001200A0
DELETE, FILE_DELETE_CHILD = 0x00010000, 0x00000040
READ_MASK = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
WRITE_MASK = READ_MASK | FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD
SE_FILE_OBJECT = 1
DACL_SECURITY_INFORMATION = 0x00000004
GRANT_ACCESS, SET_ACCESS, REVOKE_ACCESS = 1, 2, 4
TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN = 0, 0
SUB_CONTAINERS_AND_OBJECTS_INHERIT = 0x3
OBJECT_NO_INHERIT = 0x0
INHERIT_ONLY_ACE = 0x08
ACCESS_ALLOWED_ACE_TYPE = 0
ACCESS_DENIED_ACE_TYPE = 1
AclSizeInformation = 2
LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
HRESULT_ALREADY_EXISTS = 0x800700B7          # HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
PYTHON_EXE_NAMES = ("python.exe", "python3.exe", "pythonw.exe")
_MIRROR_SKIP_LIB_TOP = frozenset({"test", "idlelib", "turtledemo", "ensurepip", "site-packages"})
_MIRROR_SKIP_LIB_TOP_WITH_SITE = frozenset({"test", "idlelib", "turtledemo", "ensurepip"})
_MIRROR_LOCK = threading.Lock()
_MIRRORED_ROOTS: dict = {}    # _nt(src_root) -> mirror_dir
_VENV_CFG_LOCK = threading.Lock()
_VENV_CFG_REFS: dict = {}     # _nt(cfg_path) -> [cfg_path, orig_bytes, refcount, cfg_hash]
_ACL_GLOBAL_LOCK = threading.Lock()
_ACL_GLOBAL_MUTEX_NAME = "Local\\WinWrapAclGlobal"
_EXE_RESOLVE_CACHE: dict = {}
# Standard Windows DOS 8.3 short-name mappings for system directories (defense-in-depth even when path does not exist on disk)
_DOS83_SYSTEM_SEGMENTS = {
    "progra~1": "Program Files",
    "progra~2": "Program Files (x86)",
    "progra~3": "ProgramData",
    "docume~1": "Users",
}

# ============================= Win32 Structures (x64) =============================
# Fixed-width types (c_uint32/c_uint64/c_void_p) instead of ctypes.wintypes so struct sizes can be verified cross-platform.
DWORD, BOOL, WORD, HRESULT, LARGE_INTEGER = c_uint32, c_int32, c_uint16, c_int32, c_int64


class SECURITY_ATTRIBUTES(Structure):
    _fields_ = [("nLength", DWORD), ("lpSecurityDescriptor", c_void_p), ("bInheritHandle", BOOL)]


class OVERLAPPED(Structure):
    _fields_ = [
        ("Internal", c_size_t),
        ("InternalHigh", c_size_t),
        ("Offset", DWORD),
        ("OffsetHigh", DWORD),
        ("hEvent", c_void_p),
    ]


class STARTUPINFOW(Structure):
    _fields_ = [("cb", DWORD), ("lpReserved", c_void_p), ("lpDesktop", c_void_p), ("lpTitle", c_void_p),
                ("dwX", DWORD), ("dwY", DWORD), ("dwXSize", DWORD), ("dwYSize", DWORD), ("dwXCountChars", DWORD), ("dwYCountChars", DWORD),
                ("dwFillAttribute", DWORD), ("dwFlags", DWORD), ("wShowWindow", WORD), ("cbReserved2", WORD),
                ("lpReserved2", c_void_p), ("hStdInput", c_void_p), ("hStdOutput", c_void_p), ("hStdError", c_void_p)]


class STARTUPINFOEXW(Structure):
    _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", c_void_p)]


class PROCESS_INFORMATION(Structure):
    _fields_ = [("hProcess", c_void_p), ("hThread", c_void_p), ("dwProcessId", DWORD), ("dwThreadId", DWORD)]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(Structure):
    _fields_ = [("PerProcessUserTimeLimit", LARGE_INTEGER), ("PerJobUserTimeLimit", LARGE_INTEGER), ("LimitFlags", DWORD),
                ("MinimumWorkingSetSize", c_size_t), ("MaximumWorkingSetSize", c_size_t), ("ActiveProcessLimit", DWORD),
                ("Affinity", c_size_t), ("PriorityClass", DWORD), ("SchedulingClass", DWORD)]


class IO_COUNTERS(Structure):
    _fields_ = [("ReadOperationCount", c_uint64), ("WriteOperationCount", c_uint64), ("OtherOperationCount", c_uint64),
                ("ReadTransferCount", c_uint64), ("WriteTransferCount", c_uint64), ("OtherTransferCount", c_uint64)]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(Structure):
    _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION), ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", c_size_t), ("JobMemoryLimit", c_size_t),
                ("PeakProcessMemoryUsed", c_size_t), ("PeakJobMemoryUsed", c_size_t)]


class JOBOBJECT_BASIC_UI_RESTRICTIONS(Structure):
    _fields_ = [("UIRestrictionsClass", DWORD)]


class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(Structure):
    _fields_ = [("TotalUserTime", LARGE_INTEGER), ("TotalKernelTime", LARGE_INTEGER),
                ("ThisPeriodTotalUserTime", LARGE_INTEGER), ("ThisPeriodTotalKernelTime", LARGE_INTEGER),
                ("TotalPageFaultCount", DWORD), ("TotalProcesses", DWORD), ("ActiveProcesses", DWORD), ("TotalTerminatedProcesses", DWORD)]


class SECURITY_CAPABILITIES(Structure):
    _fields_ = [("AppContainerSid", c_void_p), ("Capabilities", c_void_p), ("CapabilityCount", DWORD), ("Reserved", DWORD)]


class TRUSTEE_W(Structure):
    _fields_ = [("pMultipleTrustee", c_void_p), ("MultipleTrusteeOperation", DWORD), ("TrusteeForm", DWORD),
                ("TrusteeType", DWORD), ("ptstrName", c_void_p)]


class EXPLICIT_ACCESS_W(Structure):
    _fields_ = [("grfAccessPermissions", DWORD), ("grfAccessMode", DWORD), ("grfInheritance", DWORD), ("Trustee", TRUSTEE_W)]


class ACL_SIZE_INFORMATION(Structure):
    _fields_ = [("AceCount", DWORD), ("AclBytesInUse", DWORD), ("AclBytesFree", DWORD)]


class ACE_HEADER(Structure):
    _fields_ = [("AceType", c_uint8), ("AceFlags", c_uint8), ("AceSize", WORD)]


#: Reference Windows SDK x64 struct sizes (verified by self-tests on any 64-bit host)
SDK_X64_SIZES = {
    "SECURITY_ATTRIBUTES": 24, "OVERLAPPED": 32, "STARTUPINFOW": 104, "STARTUPINFOEXW": 112, "PROCESS_INFORMATION": 24,
    "JOBOBJECT_BASIC_LIMIT_INFORMATION": 64, "IO_COUNTERS": 48, "JOBOBJECT_EXTENDED_LIMIT_INFORMATION": 144,
    "JOBOBJECT_BASIC_UI_RESTRICTIONS": 4, "JOBOBJECT_BASIC_ACCOUNTING_INFORMATION": 48, "SECURITY_CAPABILITIES": 24,
    "TRUSTEE_W": 32, "EXPLICIT_ACCESS_W": 48, "ACL_SIZE_INFORMATION": 12, "ACE_HEADER": 4,
}


class SandboxError(RuntimeError):
    """Raised when sandbox setup or validation fails (always mapped to EXIT_SANDBOX; never escapes public APIs)."""


# ============================= Win32 FFI Bindings (39 functions with explicit argtypes/restype) =============================
# Without explicit argtypes, ctypes passes integers as 32-bit ints, truncating 64-bit handles and pointers.
_V, _S, _I, _U, _SZ = c_void_p, c_wchar_p, c_int32, c_uint32, c_size_t
_SIGNATURES = {
    # kernel32
    "CreateJobObjectW": ("kernel32", _V, [_V, _S]),
    "SetInformationJobObject": ("kernel32", _I, [_V, _I, _V, _U]),
    "QueryInformationJobObject": ("kernel32", _I, [_V, _I, _V, _U, _V]),
    "AssignProcessToJobObject": ("kernel32", _I, [_V, _V]),
    "TerminateJobObject": ("kernel32", _I, [_V, _U]),
    "CreateProcessW": ("kernel32", _I, [_S, _V, _V, _V, _I, _U, _V, _S, _V, _V]),
    "ResumeThread": ("kernel32", _U, [_V]),
    "WaitForSingleObject": ("kernel32", _U, [_V, _U]),
    "GetExitCodeProcess": ("kernel32", _I, [_V, _V]),
    "TerminateProcess": ("kernel32", _I, [_V, _U]),
    "CloseHandle": ("kernel32", _I, [_V]),
    "CreatePipe": ("kernel32", _I, [_V, _V, _V, _U]),
    "SetHandleInformation": ("kernel32", _I, [_V, _U, _U]),
    "ReadFile": ("kernel32", _I, [_V, _V, _U, _V, _V]),
    "WriteFile": ("kernel32", _I, [_V, _V, _U, _V, _V]),
    "CancelIoEx": ("kernel32", _I, [_V, _V]),
    "LockFileEx": ("kernel32", _I, [_V, _U, _U, _U, _U, _V]),
    "UnlockFileEx": ("kernel32", _I, [_V, _U, _U, _U, _V]),
    "CreateMutexW": ("kernel32", _V, [_V, _I, _S]),
    "ReleaseMutex": ("kernel32", _I, [_V]),
    "GetFileType": ("kernel32", _U, [_V]),
    "PeekNamedPipe": ("kernel32", _I, [_V, _V, _U, _V, _V, _V]),
    "GetWindowsDirectoryW": ("kernel32", _U, [_V, _U]),
    "InitializeProcThreadAttributeList": ("kernel32", _I, [_V, _U, _U, _V]),
    "UpdateProcThreadAttribute": ("kernel32", _I, [_V, _U, _SZ, _V, _SZ, _V, _V]),
    "DeleteProcThreadAttributeList": ("kernel32", None, [_V]),
    "LocalFree": ("kernel32", _V, [_V]),
    # advapi32
    "GetNamedSecurityInfoW": ("advapi32", _U, [_S, _I, _U, _V, _V, _V, _V, _V]),
    "SetNamedSecurityInfoW": ("advapi32", _U, [_S, _I, _U, _V, _V, _V, _V]),
    "SetEntriesInAclW": ("advapi32", _U, [_U, _V, _V, _V]),
    "GetAclInformation": ("advapi32", _I, [_V, _V, _U, _I]),
    "GetAce": ("advapi32", _I, [_V, _U, _V]),
    "EqualSid": ("advapi32", _I, [_V, _V]),
    "ConvertStringSidToSidW": ("advapi32", _I, [_S, _V]),
    "ConvertSidToStringSidW": ("advapi32", _I, [_V, _V]),
    "FreeSid": ("advapi32", _V, [_V]),
    # userenv (AppContainer)
    "CreateAppContainerProfile": ("userenv", HRESULT, [_S, _S, _S, _V, _U, _V]),
    "DeriveAppContainerSidFromAppContainerName": ("userenv", HRESULT, [_S, _V]),
    "DeleteAppContainerProfile": ("userenv", HRESULT, [_S]),
}


class _Win32:
    """Thin Win32 wrapper exposing each entry in _SIGNATURES as a bound method on Windows (lazily instantiated)."""

    def __init__(self):
        if not _IS_WINDOWS:
            raise SandboxError("win_sandbox needs Windows (sys.platform == 'win32')")
        dlls = {n: ctypes.WinDLL(n, use_last_error=True) for n in ("kernel32", "advapi32", "userenv")}
        for name, (dll, restype, argtypes) in _SIGNATURES.items():
            fn = getattr(dlls[dll], name)
            fn.restype, fn.argtypes = restype, argtypes
            setattr(self, name, fn)

    @staticmethod
    def last_error() -> int:
        return ctypes.get_last_error()

    @staticmethod
    def error_text(code: int) -> str:
        try:
            return ctypes.FormatError(code).strip()
        except Exception:  # noqa: BLE001
            return ""


_API = None
_API_LOCK = threading.Lock()


def _api_singleton():
    global _API
    with _API_LOCK:
        if _API is None:
            _API = _Win32()
        return _API


def _ok(api, rc, what: str):
    """Checks a Win32 BOOL return value (0 = failure) and raises SandboxError with GetLastError."""
    if not rc:
        code = api.last_error()
        raise SandboxError(f"{what} failed (Win32 error {code}: {api.error_text(code)})")
    return rc


def _ok_code(rc, what: str):
    """Checks Win32 functions returning a DWORD error code (0 = success), e.g., GetNamedSecurityInfoW."""
    if rc:
        raise SandboxError(f"{what} failed (Win32 error {rc})")


# ============================= Pure Helpers & Physical Path Resolution =============================
def _wbuf(text: str):
    """Mutable null-terminated UTF-16LE byte buffer (CreateProcessW modifies lpCommandLine in place)."""
    raw = text.encode("utf-16-le") + b"\x00\x00"
    return (ctypes.c_char * len(raw)).from_buffer_copy(raw)


def _env_block(env: dict):
    """Unicode environment block: case-insensitively sorted 'name=value\\0' entries terminated by an extra '\\0'."""
    items = []
    for k, v in env.items():
        k, v = str(k), str(v).replace("\x00", "")
        if k and "=" not in k and "\x00" not in k:
            items.append((k, v))
    items.sort(key=lambda kv: kv[0].upper())
    text = "".join(f"{k}={v}\x00" for k, v in items) + "\x00"
    if not items:
        text = "\x00\x00"
    raw = text.encode("utf-16-le")
    return (ctypes.c_char * len(raw)).from_buffer_copy(raw)


def _cmdline(args) -> str:
    """Quotes argv into a Windows command line per MS CRT rules (matches subprocess.list2cmdline without importing subprocess)."""
    result = []
    for raw in args:
        arg = str(raw)
        if result:
            result.append(" ")
        needquote = (" " in arg) or ("\t" in arg) or not arg
        if needquote:
            result.append('"')
        bs_buf = []
        for c in arg:
            if c == "\\":
                bs_buf.append(c)
            elif c == '"':
                result.append("\\" * (len(bs_buf) * 2))
                bs_buf = []
                result.append('\\"')
            else:
                if bs_buf:
                    result.extend(bs_buf)
                    bs_buf = []
                result.append(c)
        if bs_buf:
            result.extend(bs_buf)
        if needquote:
            result.extend(bs_buf)
            result.append('"')
    return "".join(result)


def _rmtree(path: str) -> None:
    """Fast directory removal: tries os.rmdir first (instant for empty scratch dirs without importing shutil)."""
    try:
        os.rmdir(path)
        return
    except OSError:
        pass
    import shutil
    shutil.rmtree(path, ignore_errors=True)


def _validate_raw_path(raw: str) -> str:
    """Rejects NUL bytes, NT kernel/device prefixes (\\??\\, \\\\.\\, \\\\?\\UNC\\, \\\\?\\Volume),
    drive-relative paths (C:foo), and NTFS Alternate Data Streams / stray colons before normalization."""
    if not isinstance(raw, str) or not raw:
        raise SandboxError("path must be a non-empty string")
    if "\x00" in raw:
        raise SandboxError(f"refusing NUL byte in path: {raw!r}")
    norm_slash = raw.replace("/", "\\")
    up = norm_slash.upper()
    if up.startswith("\\??\\"):
        raise SandboxError(f"refusing NT kernel prefix path: {raw}")
    if up.startswith("\\\\.\\"):
        raise SandboxError(f"refusing Windows device namespace path: {raw}")
    if up.startswith("\\\\?\\UNC\\"):
        raise SandboxError(f"refusing UNC path: {raw}")
    if up.startswith("\\\\?\\VOLUME"):
        raise SandboxError(f"refusing Windows volume GUID path: {raw}")
    if up.startswith("\\\\?\\"):
        rest = norm_slash[4:]
        if not (len(rest) >= 3 and rest[0].isalpha() and rest[1] == ":" and rest[2] == "\\"):
            raise SandboxError(f"refusing non-standard extended path prefix: {raw}")
        body = rest
    else:
        body = norm_slash
    if len(body) >= 2 and body[0].isalpha() and body[1] == ":":
        if len(body) >= 3 and body[2] != "\\":
            raise SandboxError(f"refusing drive-relative path: {raw}")
        tail = body[2:]
    else:
        tail = body
    if ":" in tail:
        raise SandboxError(f"refusing NTFS alternate data stream or invalid colon in path: {raw}")
    return raw


def _strip_win_prefix(p: str) -> str:
    """Strips Windows extended path prefixes (\\\\?\\, \\\\.\\, \\\\?\\UNC\\) so local paths are not misclassified as UNC."""
    s = str(p or "")
    up = s.upper()
    if up.startswith("\\\\?\\UNC\\") or up.startswith("\\\\.\\UNC\\"):
        return "\\\\" + s[8:]
    if s.startswith("\\\\?\\") or s.startswith("\\\\.\\"):
        return s[4:]
    return s


def _expand_dos83_lexical(p: str) -> str:
    """Expands standard DOS 8.3 system short names (PROGRA~1, PROGRA~2, PROGRA~3, DOCUME~1) even if absent on disk."""
    drive, tail = ntpath.splitdrive(p)
    if not drive:
        return p
    parts = [seg for seg in tail.replace("/", "\\").split("\\") if seg]
    if parts and parts[0].lower() in _DOS83_SYSTEM_SEGMENTS:
        parts[0] = _DOS83_SYSTEM_SEGMENTS[parts[0].lower()]
        return drive + "\\" + "\\".join(parts)
    return p


def _canonical(p: str) -> str:
    """Resolves the physical canonical path via os.path.realpath (GetFinalPathNameByHandleW on Windows)
    to unwrap junctions/symlinks and expand DOS 8.3 short names while stripping extended prefixes."""
    clean = _strip_win_prefix(p)
    expanded = _expand_dos83_lexical(clean)
    drive, _ = ntpath.splitdrive(expanded)
    is_win_abs_on_posix = bool(drive) and not _IS_WINDOWS
    try:
        if is_win_abs_on_posix:
            resolved = expanded
        else:
            resolved = _strip_win_prefix(os.path.realpath(expanded))
    except (OSError, ValueError):
        resolved = expanded
    return ntpath.normcase(ntpath.normpath(resolved))


def _nt(p: str) -> str:
    return _canonical(p)


_ENV_DIRS_CACHE: dict = {}


def _within_canon(c: str, p: str) -> bool:
    """Returns True if already-canonicalized child path `c` is inside or equal to `p`."""
    try:
        return ntpath.commonpath([c, p]) == p
    except ValueError:
        return False


def _within(child: str, parent: str) -> bool:
    """Returns True if child is inside or equal to parent (after physical resolution via _canonical)."""
    return _within_canon(_canonical(child), _canonical(parent))


def _is_drive_root(p: str) -> bool:
    n = ntpath.normpath(_strip_win_prefix(p))
    drive, rest = ntpath.splitdrive(n)
    return bool(drive) and rest in ("\\", "")


def _pick(environ, name: str):
    val = environ.get(name)
    if val:
        return str(val).strip()
    low = name.lower()
    for k, v in environ.items():
        if str(k).lower() == low and v:
            return str(v).strip()
    return ""


_K32_GET_WINDIR = None


def _win32_windows_dir() -> str:
    """Retrieves the Windows directory via Win32 GetWindowsDirectoryW (fail-closed fallback when SystemRoot/windir are absent)."""
    global _K32_GET_WINDIR
    if not _IS_WINDOWS:
        return ""
    try:
        fn = _K32_GET_WINDIR
        if fn is None:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            fn = k32.GetWindowsDirectoryW
            fn.restype = _U
            fn.argtypes = [_V, _U]
            _K32_GET_WINDIR = fn
        buf = ctypes.create_unicode_buffer(260)
        n = fn(buf, 260)
        if n >= 260:
            buf = ctypes.create_unicode_buffer(n + 1)
            n = fn(buf, n + 1)
        return buf.value.strip() if n > 0 else ""
    except Exception:  # noqa: BLE001
        return ""


def _cached_env_dirs(environ) -> tuple:
    """Returns and caches canonicalized protected/system/profile tuples keyed by the 7 relevant env values.
    Fail-closed: recovers SystemRoot via Win32 GetWindowsDirectoryW when absent from environ, and raises
    SandboxError if USERPROFILE or SystemRoot cannot be determined."""
    env_vals = tuple(
        _pick(environ, v)
        for v in ("USERPROFILE", "SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "ALLUSERSPROFILE")
    )
    prof_raw, sysroot_env, windir_env = env_vals[0], env_vals[1], env_vals[2]
    if not prof_raw:
        raise SandboxError("cannot determine protected USERPROFILE directory: USERPROFILE is missing or empty (fail-closed)")
    used_win32_fallback = False
    eff_sysroot = sysroot_env or windir_env
    if not eff_sysroot:
        eff_sysroot = _win32_windows_dir()
        used_win32_fallback = True
    if not eff_sysroot:
        raise SandboxError("cannot determine protected SystemRoot/windir directory (fail-closed)")
    key = env_vals + (eff_sysroot,)
    cached = _ENV_DIRS_CACHE.get(key)
    if cached is not None and _IS_WINDOWS and not used_win32_fallback:
        return cached
    prot = []
    seen_prot = set()
    seen_drives = set()
    for v in (prof_raw, eff_sysroot) + env_vals[1:]:
        if v:
            c = _canonical(v)
            if c not in seen_prot:
                seen_prot.add(c)
                prot.append(c)
            drive = ntpath.splitdrive(_strip_win_prefix(c))[0]
            if drive:
                d_low = drive.lower()
                if d_low not in seen_drives:
                    seen_drives.add(d_low)
                    u = _canonical(drive + "\\Users")
                    if u not in seen_prot:
                        seen_prot.add(u)
                        prot.append(u)
    sys_list = []
    seen_sys = set()
    for v in (eff_sysroot,) + env_vals[1:6]:
        if v:
            c = _canonical(v)
            if c not in seen_sys:
                seen_sys.add(c)
                sys_list.append(c)
    prof_canon = _canonical(prof_raw)
    res = (tuple(prot), tuple(sys_list), prof_canon)
    if _IS_WINDOWS and not used_win32_fallback:
        if len(_ENV_DIRS_CACHE) >= 32:
            _ENV_DIRS_CACHE.clear()
        _ENV_DIRS_CACHE[key] = res
    return res


def _protected_dirs(environ) -> list:
    return list(_cached_env_dirs(environ)[0])


def _is_link_or_junction(path: str) -> bool:
    """Returns True for symlinks and Windows NTFS directory junctions (FILE_ATTRIBUTE_REPARSE_POINT)."""
    if not path:
        return False
    s = str(path)
    if os.path.islink(s):
        return True
    if _IS_WINDOWS:
        trimmed = s.rstrip("\\/")
        probe_p = trimmed if (trimmed and not trimmed.endswith(":")) else s
        try:
            return bool(getattr(os.lstat(probe_p), "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)
        except OSError:
            return False
    return False


def check_write_root(path: str, environ=None) -> str:
    """Rejects invalid raw prefixes/ADS/drive-relative paths, symlinks/junctions, resolves physical path via _canonical,
    rejects drive/user/system/UNC roots, and returns resolved path."""
    _validate_raw_path(path)
    environ = os.environ if environ is None else environ
    clean = _strip_win_prefix(path)
    if _is_link_or_junction(clean) or _is_link_or_junction(str(path)):
        raise SandboxError(f"refusing symlink/junction as writable root: {path}")
    if clean.startswith("\\\\"):
        raise SandboxError(f"refusing UNC path as writable root: {path}")
    if _is_drive_root(clean):
        raise SandboxError(f"refusing a drive root as writable root: {path}")
    real = _canonical(clean)
    if real.startswith("\\\\"):
        raise SandboxError(f"refusing UNC path as writable root: {path}")
    if _is_drive_root(real):
        raise SandboxError(f"refusing a drive root as writable root: {path}")
    prot_dirs, sys_dirs, _ = _cached_env_dirs(environ)
    for prot in prot_dirs:
        if _within_canon(prot, real):
            raise SandboxError(f"refusing writable root {path}: it contains protected folder {prot}")
    for sys_d in sys_dirs:
        if _within_canon(real, sys_d):
            raise SandboxError(f"refusing writable root inside a system area: {path}")
    return real


def check_read_root(path: str, environ=None) -> str:
    """Rejects invalid raw prefixes/ADS/drive-relative paths, resolves physical path via _canonical,
    rejects drive roots, UNC paths, and USERPROFILE ancestors, and returns resolved path."""
    _validate_raw_path(path)
    environ = os.environ if environ is None else environ
    clean = _strip_win_prefix(path)
    if clean.startswith("\\\\"):
        raise SandboxError(f"refusing UNC path as readable root: {path}")
    if _is_drive_root(clean):
        raise SandboxError(f"refusing a drive root as readable root: {path}")
    real = _canonical(clean)
    if real.startswith("\\\\"):
        raise SandboxError(f"refusing UNC path as readable root: {path}")
    if _is_drive_root(real):
        raise SandboxError(f"refusing a drive root as readable root: {path}")
    _, _, prof_canon = _cached_env_dirs(environ)
    if prof_canon and _within_canon(prof_canon, real):
        raise SandboxError(f"refusing readable root {path}: it contains the user profile {environ.get('USERPROFILE')}")
    drive = ntpath.splitdrive(real)[0]
    if drive and real == ntpath.normcase(drive + "\\Users"):
        raise SandboxError(f"refusing readable root {path}")
    return real


def _is_pe_file(path: str) -> bool:
    """Returns True when `path` is a regular file starting with a valid DOS/PE 'MZ' header."""
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"MZ"
    except OSError:
        return False


def _path_in_allowed_exe_roots(path: str, allowed_spec: tuple) -> bool:
    """Returns True when `path` lies inside an allowed recursive root or directly inside an exact root (e.g. SystemRoot)."""
    allowed_dirs_canon, exact_dirs_canon = allowed_spec
    c = _canonical(path)
    if any(_within_canon(c, d) for d in allowed_dirs_canon):
        return True
    if exact_dirs_canon:
        if os.path.isdir(path):
            return c in exact_dirs_canon
        return ntpath.dirname(c) in exact_dirs_canon
    return False


def _python_roots(python_exe: str) -> list:
    """Directories requiring read access to run Python: exe dir, venv root (if pyvenv.cfg exists), home from pyvenv.cfg, and sys prefixes.
    Validates pyvenv.cfg and its `home` entry strictly to block forged pyvenv.cfg pointing to sensitive host folders."""
    exe_dir = ntpath.dirname(python_exe)
    roots = [exe_dir]
    parent = ntpath.dirname(exe_dir)
    cfg = ntpath.join(parent, "pyvenv.cfg")
    if os.path.isfile(cfg):
        if _is_link_or_junction(cfg):
            raise SandboxError(f"refusing symlink/junction pyvenv.cfg: {cfg}")
        roots.append(parent)
        try:
            with open(cfg, encoding="utf-8", errors="replace") as f:
                for line in f:
                    k, _, v = line.partition("=")
                    if k.strip().lower() == "home" and v.strip():
                        home_raw = v.strip()
                        _validate_raw_path(home_raw)
                        if _is_link_or_junction(home_raw):
                            raise SandboxError(f"refusing symlink/junction pyvenv.cfg home: {home_raw}")
                        if not os.path.isdir(home_raw):
                            raise SandboxError(f"pyvenv.cfg home directory does not exist: {home_raw}")
                        if _IS_WINDOWS and not any(_is_pe_file(os.path.join(home_raw, n)) for n in PYTHON_EXE_NAMES):
                            raise SandboxError(f"refusing untrusted pyvenv.cfg home without a valid Python PE binary: {home_raw}")
                        roots.append(home_raw)
        except SandboxError:
            raise
        except OSError:
            pass
    if os.path.normcase(python_exe) == os.path.normcase(sys.executable):
        roots += [sys.prefix, sys.base_prefix]
    seen, out = set(), []
    for r in roots:
        n = _nt(r)
        if n not in seen and os.path.isdir(r):
            seen.add(n)
            out.append(os.path.realpath(r))
    return out


def _is_python_interpreter_name(base: str) -> bool:
    """Matches official Python interpreter names (python.exe, python3.exe, pythonw.exe) and versioned names (python3.13.exe)."""
    b = base.lower()
    if b in PYTHON_EXE_NAMES:
        return True
    if b.startswith("python3") and b.endswith(".exe"):
        mid = b[7:-4]
        if mid.endswith("w"):
            mid = mid[:-1]
        return mid == "" or (mid.startswith(".") and len(mid) > 1 and mid[1:].isdigit())
    return False


def _strip_py314_realpath_warn(stderr: str) -> str:
    """Strips benign CPython 3.14/3.15 startup realpath stderr lines without importing re."""
    out = []
    for line in stderr.splitlines(keepends=True):
        low = line.lower()
        if low.startswith("failed to find real location of ") and "python" in low and ".exe" in low:
            continue
        out.append(line)
    return "".join(out)


def _exe_roots(exe_path: str) -> list:
    """Determines automatic read grants for an executable:
    - Official Python interpreters (python.exe, python3.exe, pythonw.exe, python3.x.exe) receive interpreter/venv/stdlib roots.
    - All other binaries receive read access ONLY on their own executable file [exe_path], never exposing their parent directory.
    """
    clean = _strip_win_prefix(exe_path)
    base = ntpath.basename(clean).lower()
    if _is_python_interpreter_name(base) or (not _IS_WINDOWS and os.path.normcase(clean) == os.path.normcase(sys.executable)):
        return _python_roots(exe_path)
    return [exe_path]


def _which_fast(prog: str) -> str:
    """Lightweight PATH search avoiding top-level shutil import (which loads zlib/bz2/lzma/fnmatch)."""
    path_env = os.environ.get("PATH") or ""
    if not path_env:
        return ""
    pathext_raw = os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD"
    exts = [e for e in pathext_raw.split(os.pathsep) if e] if _IS_WINDOWS else [""]
    low_prog = prog.lower()
    has_ext = any(low_prog.endswith(e.lower()) for e in exts) if _IS_WINDOWS else True
    cand_names = [prog] if has_ext else ([prog] + [prog + e for e in exts] if _IS_WINDOWS else [prog])
    for d in path_env.split(os.pathsep):
        d = d.strip().strip('"')
        if not d:
            continue
        for name in cand_names:
            cand = os.path.join(d, name)
            if os.path.isfile(cand):
                return cand
    return ""


def _resolve_executable(prog: str) -> str:
    """Resolves an executable name or path to an existing absolute path (caching bare PATH lookups), or raises SandboxError."""
    prog = str(prog or "").strip()
    if not prog:
        raise SandboxError("executable name is empty")
    clean = _strip_win_prefix(prog)
    if ("\\" in clean) or ("/" in clean) or (":" in clean):
        if os.path.isfile(clean):
            return os.path.abspath(clean)
        if os.path.isfile(prog):
            return os.path.abspath(prog)
        raise SandboxError(f"executable not found: {prog}")
    cache_key = (clean.lower() if _IS_WINDOWS else clean, os.environ.get("PATH", ""), os.environ.get("PATHEXT", ""))
    cached = _EXE_RESOLVE_CACHE.get(cache_key)
    if cached and os.path.isfile(cached):
        return cached
    if os.path.isfile(clean):
        res = os.path.abspath(clean)
    else:
        found = _which_fast(clean) or (clean != prog and _which_fast(prog))
        if found and os.path.isfile(found):
            res = os.path.abspath(found)
        else:
            raise SandboxError(f"executable not found: {prog}")
    if len(_EXE_RESOLVE_CACHE) >= 64:
        _EXE_RESOLVE_CACHE.clear()
    _EXE_RESOLVE_CACHE[cache_key] = res
    return res


def _split_cmdline_win(cmdline: str) -> list:
    """Splits a Windows command-line string into an argv list without invoking a shell."""
    args, cur, in_q, bs = [], [], False, 0
    for ch in str(cmdline):
        if ch == "\\":
            bs += 1
        elif ch == '"':
            cur.append("\\" * (bs // 2))
            if bs % 2 == 0:
                in_q = not in_q
            else:
                cur.append('"')
            bs = 0
        elif ch in (" ", "\t") and not in_q:
            if bs:
                cur.append("\\" * bs)
                bs = 0
            if cur:
                args.append("".join(cur))
                cur = []
        else:
            if bs:
                cur.append("\\" * bs)
                bs = 0
            cur.append(ch)
    if bs:
        cur.append("\\" * bs)
    if cur:
        args.append("".join(cur))
    return args


def _apply_path_map(code: str, path_map) -> str:
    """Replaces virtual paths (e.g. /agent/out) with real Windows paths using forward slashes; longest prefix first."""
    for k in sorted((path_map or {}), key=len, reverse=True):
        code = code.replace(k, str(path_map[k]).replace("\\", "/"))
    return code


def _clamp(value, lo, hi, default):
    try:
        v = int(value)
    except (TypeError, ValueError):
        v = default
    return max(lo, min(hi, v))


def describe_limits(memory_limit_mb: int = DEFAULT_MEMORY_MB, timeout: int = DEFAULT_TIMEOUT,
                    max_processes: int = DEFAULT_MAX_PROCESSES) -> dict:
    """Returns the effective Job Object limits for the given clamped parameters."""
    mem = _clamp(memory_limit_mb, MIN_MEMORY_MB, HARD_MAX_MEMORY_MB, DEFAULT_MEMORY_MB)
    t = _clamp(timeout, 1, HARD_MAX_TIMEOUT, DEFAULT_TIMEOUT)
    procs = _clamp(max_processes, MIN_MAX_PROCESSES, HARD_MAX_PROCESSES, DEFAULT_MAX_PROCESSES)
    return {"memory_bytes": mem * 1024 * 1024, "wall_timeout_s": t, "cpu_limit_100ns": (t + CPU_GRACE_SECONDS) * 10_000_000,
            "active_processes": procs, "ui_restrictions": UI_RESTRICT_ALL,
            "limit_flags": (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                            | JOB_OBJECT_LIMIT_JOB_TIME | JOB_OBJECT_LIMIT_PRIORITY_CLASS | JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY)}


# ============================= Cross-Process File Locks (via Win32 api + OVERLAPPED) =============================
class _InterProcessLock:
    """Cross-process/thread lock backed by Win32 LockFileEx and UnlockFileEx with x64 OVERLAPPED (32 bytes)."""

    def __init__(self, lock_path: str, exclusive: bool = True, fail_immediately: bool = False, api=None):
        self.lock_path = lock_path
        self.exclusive = exclusive
        self.fail_immediately = fail_immediately
        self.api = api
        self.fd = None
        self.last_error = 0

    def acquire(self) -> bool:
        self.last_error = 0
        try:
            self.fd = open(self.lock_path, "a+b")
        except OSError as e:
            self.fd = None
            self.last_error = getattr(e, "winerror", None) or getattr(e, "errno", 0) or 1
            return not self.fail_immediately
        api = self.api
        if api is None and _IS_WINDOWS:
            try:
                api = _api_singleton()
            except Exception:  # noqa: BLE001
                api = None
        if api is None or not hasattr(api, "LockFileEx"):
            return True
        try:
            if _IS_WINDOWS and _MSVCRT is not None:
                h = _MSVCRT.get_osfhandle(self.fd.fileno())
            else:
                h = self.fd.fileno()
            flags = (LOCKFILE_EXCLUSIVE_LOCK if self.exclusive else 0) | (LOCKFILE_FAIL_IMMEDIATELY if self.fail_immediately else 0)
            ov = OVERLAPPED()
            ok = api.LockFileEx(h, flags, 0, 1, 0, byref(ov))
            if not ok:
                self.last_error = api.last_error() if hasattr(api, "last_error") else ERROR_LOCK_VIOLATION
                try:
                    self.fd.close()
                except OSError:
                    pass
                self.fd = None
                return False
            self.api = api
            return True
        except Exception:  # noqa: BLE001
            if self.fd is not None:
                try:
                    self.fd.close()
                except OSError:
                    pass
                self.fd = None
            return not self.fail_immediately

    def release(self) -> None:
        if self.fd is None:
            return
        api = self.api
        if api is not None and hasattr(api, "UnlockFileEx"):
            try:
                if _IS_WINDOWS and _MSVCRT is not None:
                    h = _MSVCRT.get_osfhandle(self.fd.fileno())
                else:
                    h = self.fd.fileno()
                ov = OVERLAPPED()
                api.UnlockFileEx(h, 0, 1, 0, byref(ov))
            except Exception:  # noqa: BLE001
                pass
        try:
            self.fd.close()
        except OSError:
            pass
        self.fd = None

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.release()


def _acquire_active_shared_lock(api=None):
    """Attempts a non-blocking shared lock on ACTIVE_LOCK_FILE in %TEMP%:
    - Returns (lock_obj, True) on success (or on non-lock I/O failure).
    - Returns (None, False) strictly when LockFileEx fails with ERROR_LOCK_VIOLATION (33), meaning cleanup is active.
    """
    lck = _InterProcessLock(ACTIVE_LOCK_FILE, exclusive=False, fail_immediately=True, api=api)
    if lck.acquire():
        return lck, True
    if lck.last_error == ERROR_LOCK_VIOLATION:
        return None, False
    return None, True


def _atomic_write_lines(filepath: str, lines: list) -> None:
    """Atomically writes unique non-empty lines via temp file + flush + os.fsync + os.replace (unlinks file if empty)."""
    unique = list(dict.fromkeys(str(x) for x in lines if x))
    if not unique:
        if os.path.exists(filepath):
            try:
                os.unlink(filepath)
            except OSError:
                pass
        return
    tmp_path = f"{filepath}.{os.getpid()}.{threading.get_ident()}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write("\n".join(unique) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, filepath)


# ============================= AppContainer Identity & Concurrent Session Tracking =============================
def _generate_session_profile_name(prefix: str = PROFILE_NAME) -> str:
    """Generates a unique per-session AppContainer profile name to isolate concurrent runs."""
    return f"{prefix}.s_{os.getpid()}_{os.urandom(4).hex()}"


def _extract_session_pid(profile_name: str):
    """Extracts the <pid> from an ephemeral session name `<PROFILE_NAME>.s_<pid>_<hex>`, or returns None."""
    marker = PROFILE_NAME + ".s_"
    s = str(profile_name or "")
    if not s.lower().startswith(marker.lower()):
        return None
    rest = s[len(marker):]
    pid_part, sep, _hex_part = rest.partition("_")
    if not sep or not pid_part.isdigit():
        return None
    try:
        val = int(pid_part)
        return val if val > 0 else None
    except ValueError:
        return None


def _is_pid_alive(pid: int, _k32=None) -> bool:
    """Fail-safe PID liveness check via OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION):
    - Returns False ONLY when OpenProcess fails with ERROR_INVALID_PARAMETER (87) or GetExitCodeProcess != STILL_ACTIVE (259).
    - Returns True on ERROR_ACCESS_DENIED (5) or any unknown error to avoid deleting a live session.
    """
    if not pid or int(pid) <= 0:
        return False
    if _k32 is None:
        if not _IS_WINDOWS:
            return False
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype, k32.OpenProcess.argtypes = c_void_p, [c_uint32, c_int32, c_uint32]
        k32.GetExitCodeProcess.restype, k32.GetExitCodeProcess.argtypes = c_int32, [c_void_p, c_void_p]
        k32.CloseHandle.restype, k32.CloseHandle.argtypes = c_int32, [c_void_p]
        last_err = ctypes.get_last_error
    else:
        k32 = _k32
        last_err = _k32.last_error
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, int(pid))
    if not h:
        err = last_err()
        if err == ERROR_INVALID_PARAMETER:
            return False
        return True
    code = c_uint32(0)
    ok = k32.GetExitCodeProcess(h, byref(code))
    k32.CloseHandle(h)
    if not ok:
        return True
    return code.value == STILL_ACTIVE


def _load_persisted_session_map() -> dict:
    """Reads the ephemeral session map `profile_name -> [granted_paths]` from .winsbx_sessions_records."""
    out = {}
    if not os.path.isfile(SESSIONS_RECORDS_FILE):
        return out
    try:
        with open(SESSIONS_RECORDS_FILE, encoding="utf-8", errors="replace") as f:
            for line in f:
                raw = line.strip()
                if not raw:
                    continue
                name, sep, paths_str = raw.partition("\t")
                name = name.strip()
                if not name:
                    continue
                paths = [p for p in paths_str.split("|") if p] if sep else []
                prev = out.get(name, [])
                out[name] = list(dict.fromkeys(prev + paths))
    except OSError:
        pass
    return out


def _load_persisted_sessions() -> list:
    """Returns the list of ephemeral AppContainer profile names recorded in .winsbx_sessions_records."""
    return list(_load_persisted_session_map().keys())


def _save_persisted_session_map(session_map: dict) -> None:
    lines = []
    for name, paths in (session_map or {}).items():
        if not name:
            continue
        clean_paths = list(dict.fromkeys(str(p) for p in (paths or ()) if p))
        lines.append(f"{name}\t{'|'.join(clean_paths)}" if clean_paths else str(name))
    try:
        _atomic_write_lines(SESSIONS_RECORDS_FILE, lines)
    except OSError:
        pass


def _save_persisted_sessions(names) -> None:
    if isinstance(names, dict):
        _save_persisted_session_map(names)
        return
    current = _load_persisted_session_map()
    new_map = {str(n): current.get(str(n), []) for n in (names or ()) if n}
    _save_persisted_session_map(new_map)


_RECORDS_IO_LOCK = threading.Lock()
_RECORDED_EPHEMERAL_SESSIONS: set = set()


def _record_session_profile(name: str, paths=()) -> None:
    with _RECORDS_IO_LOCK, _InterProcessLock(RECORDS_LOCK_FILE, exclusive=True):
        smap = _load_persisted_session_map()
        prev = smap.get(name, [])
        smap[name] = list(dict.fromkeys(prev + [str(p) for p in (paths or ()) if p]))
        _save_persisted_session_map(smap)
        _RECORDED_EPHEMERAL_SESSIONS.add(name)


def _unrecord_session_profile(name: str) -> None:
    with _RECORDS_IO_LOCK, _InterProcessLock(RECORDS_LOCK_FILE, exclusive=True):
        _RECORDED_EPHEMERAL_SESSIONS.discard(name)
        if os.path.isfile(SESSIONS_RECORDS_FILE):
            smap = _load_persisted_session_map()
            if name in smap:
                smap.pop(name, None)
                _save_persisted_session_map(smap)


def _discover_orphan_session_map() -> dict:
    """Discovers candidate ephemeral session profiles starting with `<PROFILE_NAME>.s_` and their recorded ACE paths."""
    smap = _load_persisted_session_map()
    prefix = (PROFILE_NAME + ".s_").lower()
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        ac_dir = os.path.join(local_app, "Packages")
        if os.path.isdir(ac_dir):
            try:
                for entry in os.listdir(ac_dir):
                    if entry.lower().startswith(prefix) and entry not in smap:
                        smap[entry] = []
            except OSError:
                pass
    return smap


def _discover_orphan_session_profiles() -> list:
    return list(_discover_orphan_session_map().keys())


class _AppContainerProfile:
    """Zero-capability AppContainer profile (no network, no user profile access). Supports shared or per-session names."""

    def __init__(self, api, name: str = PROFILE_NAME):
        self.api, self.name, self.sid = api, name, 0
        psid = c_void_p()
        hr = api.CreateAppContainerProfile(name, "win_sandbox", "Isolated process executed in win_sandbox", None, 0, byref(psid))
        if (hr & 0xFFFFFFFF) == HRESULT_ALREADY_EXISTS:
            psid = c_void_p()
            hr = api.DeriveAppContainerSidFromAppContainerName(name, byref(psid))
        if hr != 0 or not psid.value:
            raise SandboxError(f"AppContainer profile unavailable (HRESULT 0x{hr & 0xFFFFFFFF:08X})")
        self.sid = psid.value

    def sid_string(self) -> str:
        p = c_void_p()
        if not self.api.ConvertSidToStringSidW(self.sid, byref(p)) or not p.value:
            return ""
        try:
            return ctypes.wstring_at(p.value)
        finally:
            self.api.LocalFree(p.value)

    def close(self):
        if self.sid:
            self.api.FreeSid(self.sid)
            self.sid = 0


_PROFILE = None
_PROFILE_LOCK = threading.Lock()


def _profile_singleton(api):
    global _PROFILE
    with _PROFILE_LOCK:
        if _PROFILE is None:
            _PROFILE = _AppContainerProfile(api, PROFILE_NAME)
        return _PROFILE


def _reset_profile_singleton(api, stale_profile=None):
    """Safely closes and recreates the cached shared AppContainer profile if deleted externally (e.g., --cleanup)."""
    global _PROFILE
    with _PROFILE_LOCK:
        if stale_profile is None or _PROFILE is stale_profile:
            old = _PROFILE
            _PROFILE = None
            if old is not None:
                try:
                    old.close()
                except Exception:  # noqa: BLE001
                    pass
        if _PROFILE is None:
            _PROFILE = _AppContainerProfile(api, PROFILE_NAME)
        return _PROFILE


# ============================= Ephemeral Session Pool (Pre-warm + Async Retire) =============================
_EPHEMERAL_POOL_SIZE = 3
_POOL_LOCK = threading.Lock()
_POOL_COND = threading.Condition(_POOL_LOCK)
_POOL_READY: list = []          # [(profile_name, _AppContainerProfile), ...]
_POOL_RETIRE: list = []         # [(api, _AppContainerProfile, profile_name), ...]
_POOL_REFILL_ACTIVE: int = 0
_POOL_RETIRE_ACTIVE: int = 0
_POOL_WANT_REFILL: bool = False
_POOL_PAUSED: bool = False
_POOL_API = None
_POOL_REFILL_THREAD = None
_POOL_RETIRE_THREAD = None
_POOL_ONE_SHOT = threading.local()


def _pool_enabled() -> bool:
    if not _IS_WINDOWS or getattr(_POOL_ONE_SHOT, "active", False):
        return False
    return os.environ.get("WIN_WRAP_DISABLE_SESSION_POOL", "").strip().lower() not in ("1", "true", "yes", "on")


def _retire_ephemeral_sync(r_api, r_prof, r_name: str) -> None:
    """Deletes a retired single-use AppContainer profile and removes any crash-recovery record."""
    if r_name:
        with _GRANT_LOCK:
            _OWN_EPHEMERAL_SESSIONS.pop(r_name, None)
    if r_prof is not None:
        try:
            r_prof.close()
        except Exception:  # noqa: BLE001
            pass
    if r_name:
        try:
            (r_api or _api_singleton()).DeleteAppContainerProfile(r_name)
        except Exception:  # noqa: BLE001
            pass
        if r_name in _RECORDED_EPHEMERAL_SESSIONS or os.path.isfile(SESSIONS_RECORDS_FILE):
            _unrecord_session_profile(r_name)


def _pool_refill_worker() -> None:
    global _POOL_REFILL_ACTIVE
    while True:
        with _POOL_LOCK:
            while not (_POOL_WANT_REFILL and not _POOL_PAUSED and len(_POOL_READY) < _EPHEMERAL_POOL_SIZE and _POOL_API is not None):
                _POOL_COND.wait(timeout=2.0)
            api = _POOL_API
            _POOL_REFILL_ACTIVE += 1
        pname = _generate_session_profile_name()
        pobj = None
        try:
            # Unused pre-warmed profiles hold zero host NTFS ACEs and are auto-discovered in %LOCALAPPDATA%\Packages on crash
            pobj = _AppContainerProfile(api, pname)
            with _GRANT_LOCK:
                _OWN_EPHEMERAL_SESSIONS[pname] = (pobj, None, [])
        except Exception:  # noqa: BLE001
            pobj = None
        with _POOL_LOCK:
            _POOL_REFILL_ACTIVE -= 1
            if pobj is not None:
                if _POOL_PAUSED or not _POOL_WANT_REFILL:
                    _POOL_RETIRE.append((api, pobj, pname))
                else:
                    _POOL_READY.append((pname, pobj))
            _POOL_COND.notify_all()


def _pool_retire_worker() -> None:
    global _POOL_RETIRE_ACTIVE
    while True:
        with _POOL_LOCK:
            while not _POOL_RETIRE:
                _POOL_COND.wait(timeout=2.0)
            r_api, r_prof, r_name = _POOL_RETIRE.pop(0)
            _POOL_RETIRE_ACTIVE += 1
        try:
            _retire_ephemeral_sync(r_api, r_prof, r_name)
        finally:
            with _POOL_LOCK:
                _POOL_RETIRE_ACTIVE -= 1
                _POOL_COND.notify_all()


def _ensure_pool_workers_locked(api) -> None:
    global _POOL_API, _POOL_REFILL_THREAD, _POOL_RETIRE_THREAD
    _POOL_API = api
    if _POOL_REFILL_THREAD is None or not _POOL_REFILL_THREAD.is_alive():
        _POOL_REFILL_THREAD = threading.Thread(target=_pool_refill_worker, name="win_wrap_pool_refill", daemon=True)
        _POOL_REFILL_THREAD.start()
    if _POOL_RETIRE_THREAD is None or not _POOL_RETIRE_THREAD.is_alive():
        _POOL_RETIRE_THREAD = threading.Thread(target=_pool_retire_worker, name="win_wrap_pool_retire", daemon=True)
        _POOL_RETIRE_THREAD.start()


def _acquire_ephemeral_profile(api, persistent_paths, *, allow_pool: bool = True) -> tuple:
    """Returns (profile_name, profile_obj, from_pool). Every profile is strictly single-use."""
    global _POOL_WANT_REFILL
    if allow_pool and _pool_enabled():
        with _POOL_LOCK:
            if not _POOL_PAUSED:
                _POOL_WANT_REFILL = True
                _ensure_pool_workers_locked(api)
                if _POOL_READY:
                    pname, pobj = _POOL_READY.pop(0)
                    _POOL_COND.notify_all()
                    return pname, pobj, True
                _POOL_COND.notify_all()
    pname = _generate_session_profile_name()
    if not allow_pool:
        _record_session_profile(pname, persistent_paths)
    pobj = _AppContainerProfile(api, pname)
    return pname, pobj, False


def _retire_ephemeral_profile(api, prof, name: str, *, async_retire: bool = True) -> None:
    """Retires a used single-use AppContainer profile asynchronously (or synchronously when pooling is off)."""
    if async_retire and _pool_enabled():
        with _POOL_LOCK:
            if not _POOL_PAUSED:
                _ensure_pool_workers_locked(api)
                _POOL_RETIRE.append((api, prof, name))
                _POOL_COND.notify_all()
                return
    _retire_ephemeral_sync(api, prof, name)


def _drain_ephemeral_pool(api=None, *, discard_ready: bool = True) -> None:
    """Synchronously drains all queued/in-flight ephemeral profile retirements and discards pre-warmed profiles."""
    global _POOL_PAUSED, _POOL_WANT_REFILL
    with _POOL_LOCK:
        _POOL_PAUSED = True
        if discard_ready:
            _POOL_WANT_REFILL = False
        has_retire_worker = _POOL_RETIRE_THREAD is not None and _POOL_RETIRE_THREAD.is_alive()
    try:
        while True:
            sync_batch = []
            with _POOL_LOCK:
                if discard_ready and _POOL_READY:
                    use_api = api or _POOL_API
                    while _POOL_READY:
                        pname, pobj = _POOL_READY.pop(0)
                        _POOL_RETIRE.append((use_api, pobj, pname))
                if not has_retire_worker and _POOL_RETIRE:
                    sync_batch = list(_POOL_RETIRE)
                    _POOL_RETIRE.clear()
                elif _POOL_RETIRE or _POOL_REFILL_ACTIVE > 0 or _POOL_RETIRE_ACTIVE > 0:
                    _POOL_COND.notify_all()
                    _POOL_COND.wait(timeout=0.5)
                    continue
                else:
                    break
            for r_api, r_prof, r_name in sync_batch:
                _retire_ephemeral_sync(r_api, r_prof, r_name)
    finally:
        with _POOL_LOCK:
            _POOL_PAUSED = False
            _POOL_COND.notify_all()


# ============================= DACLs & Persistent Grant Records (.winsbx_granted_records) =============================
_GRANTED: dict = {}            # path -> mode ("r"/"w") granted in this process (used by cleanup_sandbox)
_GRANT_LOCK = threading.Lock()
_ACTIVE_RUNS: int = 0          # Active execution counter to reject concurrent cleanup_sandbox calls
_RUNS_LOCK = threading.Lock()
# Per-process ephemeral resources cleaned up safely by _atexit_cleanup without touching the shared profile
_OWN_EPHEMERAL_SESSIONS: dict = {}   # profile_name -> (profile_obj, acl_obj, list_of_granted_paths)
_OWN_SCRATCH_DIRS: set = set()       # Temporary scratch directories owned by this process


def _load_persisted_grants() -> list:
    """Reads paths recorded in .winsbx_granted_records (crash safety net if a prior process died before cleanup_sandbox)."""
    if not os.path.isfile(GRANTED_RECORDS_FILE):
        return []
    try:
        with open(GRANTED_RECORDS_FILE, encoding="utf-8", errors="replace") as f:
            return [line.strip() for line in f if line.strip()]
    except OSError:
        return []


def _save_persisted_grants(paths) -> None:
    """Atomically saves granted paths to .winsbx_granted_records (removes the file when empty)."""
    try:
        _atomic_write_lines(GRANTED_RECORDS_FILE, paths or [])
    except OSError:
        pass


def _record_grant(path: str, mode: str, persist: bool = True) -> None:
    with _GRANT_LOCK:
        cur = _GRANTED.get(path)
        if not persist:
            _GRANTED[path] = "w" if mode == "w" or cur == "w" else "r"
            return
        if cur in ("w", mode) and os.path.isfile(GRANTED_RECORDS_FILE):
            return
    with _GRANT_LOCK, _InterProcessLock(RECORDS_LOCK_FILE, exclusive=True):
        _GRANTED[path] = "w" if mode == "w" or _GRANTED.get(path) == "w" else "r"
        if persist:
            existing = _load_persisted_grants()
            if path not in existing:
                existing.append(path)
                _save_persisted_grants(existing)


def _unrecord_grant(path: str, persist: bool = True) -> None:
    if not persist:
        with _GRANT_LOCK:
            _GRANTED.pop(path, None)
        return
    with _GRANT_LOCK, _InterProcessLock(RECORDS_LOCK_FILE, exclusive=True):
        _GRANTED.pop(path, None)
        if os.path.isfile(GRANTED_RECORDS_FILE):
            existing = [p for p in _load_persisted_grants() if _nt(p) != _nt(path)]
            _save_persisted_grants(existing)


class _AclPathLock:
    """Global lightweight lock serializing NTFS DACL read-modify-write and pyvenv.cfg replacement across threads and
    processes so parent-child (OI)(CI) inheritance propagation never races with concurrent grants or revokes.
    Combines an in-process threading.Lock with a single Win32 Named Mutex (Local\\WinWrapAclGlobal), treating
    WAIT_ABANDONED (0x80) as a valid acquisition while child process execution runs fully in parallel."""

    def __init__(self, path: str = None, api=None, timeout_ms: int = 30000):
        self._path = path or ""
        self._api = api
        self._timeout_ms = timeout_ms
        self._tlock = _ACL_GLOBAL_LOCK
        self._mutex_name = _ACL_GLOBAL_MUTEX_NAME
        self._hmutex = 0
        self._acquired_mutex = False

    def __enter__(self):
        self._tlock.acquire()
        api = self._api
        if api is None and _IS_WINDOWS:
            api = _api_singleton()
            self._api = api
        if api is not None and hasattr(api, "CreateMutexW") and hasattr(api, "WaitForSingleObject"):
            h = api.CreateMutexW(None, 0, self._mutex_name)
            if not h:
                code = api.last_error()
                self._tlock.release()
                raise SandboxError(f"CreateMutexW({self._mutex_name}) failed (Win32 error {code})")
            self._hmutex = h
            rc = api.WaitForSingleObject(h, self._timeout_ms)
            if rc in (WAIT_OBJECT_0, WAIT_ABANDONED):
                self._acquired_mutex = True
            else:
                try:
                    api.CloseHandle(h)
                finally:
                    self._hmutex = 0
                    self._tlock.release()
                raise SandboxError(f"WaitForSingleObject({self._mutex_name}) failed (rc=0x{rc & 0xFFFFFFFF:08X})")
        return self

    def __exit__(self, *_exc):
        try:
            if self._hmutex and self._api is not None:
                try:
                    if self._acquired_mutex and hasattr(self._api, "ReleaseMutex"):
                        self._api.ReleaseMutex(self._hmutex)
                finally:
                    self._acquired_mutex = False
                    if hasattr(self._api, "CloseHandle"):
                        self._api.CloseHandle(self._hmutex)
                    self._hmutex = 0
        finally:
            self._tlock.release()


class _AclManager:
    """Ensures the AppContainer SID (or ALL APPLICATION PACKAGES) holds read or write permissions, auditing DENY ACEs and ignoring INHERIT_ONLY_ACE."""

    def __init__(self, api, sid: int, persist: bool = True):
        self.api, self.sid, self.persist = api, sid, persist
        self.newly_granted = []
        cached = getattr(api, "_cached_aap_sid", 0) if isinstance(api, _Win32) else 0
        if cached:
            self._aap = cached
            self._owns_aap = False
        else:
            p = c_void_p()
            _ok(api, api.ConvertStringSidToSidW(ALL_APP_PACKAGES_SID, byref(p)), "ConvertStringSidToSidW")
            self._aap = p.value
            if isinstance(api, _Win32):
                api._cached_aap_sid = p.value
                self._owns_aap = False
            else:
                self._owns_aap = True

    def close(self):
        if self._aap:
            if getattr(self, "_owns_aap", True):
                self.api.LocalFree(self._aap)
            self._aap = 0

    def _dacl(self, path):
        pdacl, psd = c_void_p(), c_void_p()
        _ok_code(self.api.GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, byref(pdacl), None, byref(psd)),
                 f"GetNamedSecurityInfoW({path})")
        return pdacl, psd

    def _masks(self, path: str) -> tuple:
        """Returns (effective_allow_mask, own_sid_allow_mask, deny_mask).
        Inspects both ACCESS_ALLOWED_ACE_TYPE (0) and ACCESS_DENIED_ACE_TYPE (1) for our SID and ALL APPLICATION PACKAGES,
        ignores entries carrying INHERIT_ONLY_ACE (0x08), and subtracts deny_mask from allow_union.
        """
        api = self.api
        pdacl, psd = self._dacl(path)
        try:
            if not pdacl.value:
                return 0xFFFFFFFF, 0, 0
            info = ACL_SIZE_INFORMATION()
            _ok(api, api.GetAclInformation(pdacl, byref(info), sizeof(info), AclSizeInformation), "GetAclInformation")
            allow_union, own_sid_allow, deny_union = 0, 0, 0
            for i in range(info.AceCount):
                pace = c_void_p()
                if not api.GetAce(pdacl, i, byref(pace)) or not pace.value:
                    continue
                hdr = ACE_HEADER.from_address(pace.value)
                if hdr.AceFlags & INHERIT_ONLY_ACE:
                    continue
                ace_type = hdr.AceType
                if ace_type not in (ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE):
                    continue
                mask = c_uint32.from_address(pace.value + 4).value          # Header(4) + Mask(4) + SidStart
                sid_ptr = pace.value + 8
                is_own = bool(api.EqualSid(sid_ptr, self.sid))
                is_aap = False if is_own else bool(api.EqualSid(sid_ptr, self._aap))
                if not (is_own or is_aap):
                    continue
                if ace_type == ACCESS_DENIED_ACE_TYPE:
                    deny_union |= mask
                else:
                    allow_union |= mask
                    if is_own:
                        own_sid_allow |= mask
            effective = allow_union & (~deny_union & 0xFFFFFFFF)
            return effective, own_sid_allow, deny_union
        finally:
            if psd.value:
                api.LocalFree(psd.value)

    def effective_mask(self, path: str) -> int:
        """Effective allow mask for our AppContainer SID or ALL APPLICATION PACKAGES after filtering INHERIT_ONLY_ACE and subtracting DENY ACEs."""
        return self._masks(path)[0]

    def has_own_sid_ace(self, path: str) -> bool:
        """Returns True if the target carries an explicit allow ACE for this container's own SID."""
        return self._masks(path)[1] != 0

    def _modify(self, path: str, mask: int, mode: int):
        api = self.api
        with _AclPathLock(path, api=api):
            ea = EXPLICIT_ACCESS_W()
            inherit = SUB_CONTAINERS_AND_OBJECTS_INHERIT if os.path.isdir(path) else OBJECT_NO_INHERIT
            ea.grfAccessPermissions, ea.grfAccessMode, ea.grfInheritance = mask, mode, inherit
            ea.Trustee.MultipleTrusteeOperation, ea.Trustee.TrusteeForm, ea.Trustee.TrusteeType = 0, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN
            ea.Trustee.ptstrName = self.sid
            old, psd = self._dacl(path)
            new = c_void_p()
            try:
                _ok_code(api.SetEntriesInAclW(1, byref(ea), old, byref(new)), "SetEntriesInAclW")
                _ok_code(api.SetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, new, None), f"SetNamedSecurityInfoW({path})")
            finally:
                if new.value:
                    api.LocalFree(new.value)
                if psd.value:
                    api.LocalFree(psd.value)

    def ensure(self, path: str, mode: str, *, persist: bool = None) -> bool:
        """mode: 'r' (read/execute) or 'w' (read/write/delete). Raises SandboxError on intersecting DENY ACE.
        Returns True if an own-SID allow ACE exists or was granted, False if access is already provided by ALL APPLICATION PACKAGES."""
        do_persist = getattr(self, "persist", True) if persist is None else bool(persist)
        need = READ_MASK if mode == "r" else WRITE_MASK
        masks = self._masks(path)
        eff, own = masks[0], masks[1]
        deny = masks[2] if len(masks) > 2 else 0
        if deny & need:
            raise SandboxError(
                f"explicit DENY ACE (mask 0x{deny:08X}) on {path} blocks required {'read' if mode == 'r' else 'write'} "
                f"permissions (0x{need:08X}) for the sandbox container or ALL APPLICATION PACKAGES"
            )
        if (eff & need) == need:
            if own != 0:
                _record_grant(path, mode, persist=do_persist)
                return True
            return False
        try:
            self._modify(path, need, GRANT_ACCESS)
        except SandboxError as e:
            raise SandboxError(f"cannot grant the sandbox {'read' if mode == 'r' else 'write'} access to {path}: {e}. "
                               f"Run once as an administrator: icacls \"{path}\" /grant *{ALL_APP_PACKAGES_SID}:(OI)(CI)(RX)") from None
        self.newly_granted.append((path, own, do_persist))
        eff_after, _, deny_after = (self._masks(path) + (0,))[:3]
        if deny_after & need:
            raise SandboxError(f"explicit DENY ACE (0x{deny_after:08X}) on {path} overrides granted access")
        if (eff_after & need) != need:
            raise SandboxError(f"access grant on {path} did not take effect (inheritance blocked or overridden by DENY ACE?)")
        _record_grant(path, mode, persist=do_persist)
        return True

    def revoke(self, path: str) -> None:
        if not os.path.exists(path):
            return
        self._modify(path, 0, REVOKE_ACCESS)

    def rollback_newly_granted(self) -> None:
        """Reverts every ACL newly modified by ensure() on this instance (prevents orphaned host ACEs on launch failure)."""
        seen = set()
        for path, prev_own, persisted in reversed(self.newly_granted):
            k = _nt(path)
            if k in seen:
                continue
            seen.add(k)
            try:
                if prev_own == 0:
                    self.revoke(path)
                    _unrecord_grant(path, persist=persisted)
                else:
                    self._modify(path, prev_own, SET_ACCESS)
            except Exception:  # noqa: BLE001
                pass
        self.newly_granted.clear()


# ============================= Process Attribute List =============================
class _AttrList:
    """PROC_THREAD_ATTRIBUTE_LIST: binds AppContainer SECURITY_CAPABILITIES and restricts inherited handles to the 3 stdio pipes."""

    def __init__(self, api, count: int):
        self.api, self._keep = api, []
        size = c_size_t(0)
        api.InitializeProcThreadAttributeList(None, count, 0, byref(size))     # Expected ERROR_INSUFFICIENT_BUFFER to query required size
        if not size.value:
            raise SandboxError("InitializeProcThreadAttributeList returned no size")
        self.buf = ctypes.create_string_buffer(size.value)
        _ok(api, api.InitializeProcThreadAttributeList(self.buf, count, 0, byref(size)), "InitializeProcThreadAttributeList")
        self._live = True

    def set(self, attribute: int, obj) -> None:
        value = obj if isinstance(obj, ctypes.Array) else byref(obj)
        _ok(self.api, self.api.UpdateProcThreadAttribute(self.buf, 0, attribute, value, sizeof(obj), None, None), "UpdateProcThreadAttribute")
        self._keep.append(obj)                       # Keep buffers alive until CreateProcessW returns

    @property
    def address(self) -> int:
        return ctypes.addressof(self.buf)

    def close(self):
        if self._live:
            self._live = False
            self.api.DeleteProcThreadAttributeList(self.buf)


# ============================= Core Process Execution (_execute) =============================
class _Request:
    __slots__ = ("exe", "args", "stdin_bytes", "timeout", "memory_mb", "max_processes", "cwd", "env", "granted_dirs")

    def __init__(self, exe: str, args: list, stdin_bytes: bytes, timeout: int, memory_mb: int,
                 max_processes: int, cwd: str, env: dict, granted_dirs: tuple = ()):
        self.exe = exe
        self.args = list(args)
        self.stdin_bytes = stdin_bytes
        self.timeout = timeout
        self.memory_mb = memory_mb
        self.max_processes = max_processes
        self.cwd = cwd
        self.env = env
        self.granted_dirs = tuple(granted_dirs or ())


class _Result:
    __slots__ = ("stdout", "stderr", "exit_code", "timed_out")

    def __init__(self, stdout="", stderr="", exit_code=0, timed_out=False):
        self.stdout, self.stderr, self.exit_code, self.timed_out = stdout, stderr, exit_code, timed_out


def _pump_read(api, handle, sink: list, cap: int):
    """Drains a pipe until EOF; stores up to `cap` bytes and keeps draining excess so the child never deadlocks."""
    buf = ctypes.create_string_buffer(65536)
    n, total = c_uint32(0), 0
    while True:
        if not api.ReadFile(handle, buf, 65536, byref(n), None) or n.value == 0:
            return
        if total < cap:
            take = min(n.value, cap - total)
            sink.append(buf.raw[:take])
            total += take


def _pump_write(api, handle, data: bytes, release):
    """Writes stdin data to the child pipe and closes the handle to signal EOF."""
    n, off = c_uint32(0), 0
    try:
        while off < len(data):
            chunk = data[off:off + 65536]
            if not api.WriteFile(handle, chunk, len(chunk), byref(n), None) or n.value == 0:
                break                                  # Child closed stdin or exited
            off += n.value
    finally:
        release(handle)


def _decode(chunks: list) -> str:
    return b"".join(chunks).decode("utf-8", errors="replace").replace("\r\n", "\n")


def _execute(api, req: _Request, profile) -> _Result:
    """Executes the target binary inside an AppContainer and Job Object.
    Mandatory security order: create Job + limits -> create pipes -> CreateProcessW (suspended)
    -> AssignProcessToJobObject -> ResumeThread (no target instruction executes unconfined).
    """
    lock = threading.Lock()
    open_handles: set = set()

    def track(h):
        with lock:
            open_handles.add(h)
        return h

    def release(h):
        with lock:
            if h not in open_handles:
                return
            open_handles.discard(h)
        api.CloseHandle(h)

    job = proc = 0
    in_parent = out_parent = err_parent = 0
    job_terminated = False
    attr = None
    write_thread = None
    threads: list = []
    try:
        # 1) Job Object & resource limits
        hjob = api.CreateJobObjectW(None, None)
        if not hjob:
            raise SandboxError(f"CreateJobObjectW failed (Win32 error {api.last_error()})")
        job = track(hjob)
        lim = describe_limits(req.memory_mb, req.timeout, req.max_processes)
        ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        basic = ext.BasicLimitInformation
        basic.LimitFlags = lim["limit_flags"]
        basic.ActiveProcessLimit = lim["active_processes"]
        basic.PerJobUserTimeLimit = lim["cpu_limit_100ns"]
        basic.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS
        ext.ProcessMemoryLimit = lim["memory_bytes"]
        ext.JobMemoryLimit = lim["memory_bytes"]
        _ok(api, api.SetInformationJobObject(job, JobObjectExtendedLimitInformation, byref(ext), sizeof(ext)), "SetInformationJobObject(limits)")
        ui = JOBOBJECT_BASIC_UI_RESTRICTIONS(UI_RESTRICT_ALL)
        _ok(api, api.SetInformationJobObject(job, JobObjectBasicUIRestrictions, byref(ui), sizeof(ui)), "SetInformationJobObject(ui)")

        # 2) Anonymous pipes: child reads stdin, writes stdout/stderr; parent ends are non-inheritable
        sa = SECURITY_ATTRIBUTES(sizeof(SECURITY_ATTRIBUTES), None, 1)
        inline_stdin = 0 < len(req.stdin_bytes) <= 32768

        def pipe(child_reads: bool, buf_size: int = 0):
            r, w = c_void_p(), c_void_p()
            _ok(api, api.CreatePipe(byref(r), byref(w), byref(sa), buf_size), "CreatePipe")
            track(r.value)
            track(w.value)
            parent_end, child_end = (w.value, r.value) if child_reads else (r.value, w.value)
            _ok(api, api.SetHandleInformation(parent_end, HANDLE_FLAG_INHERIT, 0), "SetHandleInformation")
            return parent_end, child_end

        in_parent, in_child = pipe(True, 65536 if inline_stdin else 0)
        out_parent, out_child = pipe(False)
        err_parent, err_child = pipe(False)

        # 3) Process attributes: zero-capability AppContainer SID + strict 3-handle whitelist
        caps = SECURITY_CAPABILITIES()
        caps.AppContainerSid, caps.Capabilities, caps.CapabilityCount = profile.sid, None, 0
        inherit_list = (c_void_p * 3)(in_child, out_child, err_child)
        attr = _AttrList(api, 2)
        attr.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, caps)
        attr.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit_list)
        si = STARTUPINFOEXW()
        si.StartupInfo.cb = sizeof(STARTUPINFOEXW)
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
        si.StartupInfo.hStdInput, si.StartupInfo.hStdOutput, si.StartupInfo.hStdError = in_child, out_child, err_child
        si.lpAttributeList = attr.address

        # 4) Spawn suspended process inside AppContainer
        cmd = _wbuf(_cmdline(req.args))
        env = _env_block(req.env)
        pi = PROCESS_INFORMATION()
        flags = CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW
        _ok(api, api.CreateProcessW(req.exe, cmd, None, None, 1, flags, env, req.cwd, byref(si), byref(pi)), "CreateProcessW")
        proc, thread = track(pi.hProcess), track(pi.hThread)
        # Close child pipe ends in parent so EOF is delivered when child exits
        for h in (in_child, out_child, err_child):
            release(h)

        # 5) Assign to Job Object before resuming the primary thread
        if not api.AssignProcessToJobObject(job, proc):
            code = api.last_error()
            api.TerminateProcess(proc, EXIT_SANDBOX)
            raise SandboxError(f"AssignProcessToJobObject failed (Win32 error {code}); the process was terminated before running any code")
        if api.ResumeThread(thread) == 0xFFFFFFFF:
            api.TerminateProcess(proc, EXIT_SANDBOX)
            raise SandboxError(f"ResumeThread failed (Win32 error {api.last_error()})")
        release(thread)

        # 6) Concurrent pipe I/O threads and wall-clock wait
        out_chunks, err_chunks = [], []
        read_threads = [
            threading.Thread(target=_pump_read, args=(api, out_parent, out_chunks, MAX_CAPTURE_BYTES), daemon=True),
            threading.Thread(target=_pump_read, args=(api, err_parent, err_chunks, MAX_CAPTURE_BYTES), daemon=True),
        ]
        write_thread = None
        if not req.stdin_bytes:
            release(in_parent)
        elif inline_stdin:
            _pump_write(api, in_parent, req.stdin_bytes, release)
        else:
            write_thread = threading.Thread(target=_pump_write, args=(api, in_parent, req.stdin_bytes, release), daemon=True)
        threads = ([write_thread] if write_thread is not None else []) + read_threads
        for t in threads:
            t.start()
        rc = api.WaitForSingleObject(proc, int(req.timeout * 1000))
        timed_out = rc == WAIT_TIMEOUT
        if rc not in (WAIT_OBJECT_0, WAIT_TIMEOUT):
            timed_out = True
            wait_error = f"WaitForSingleObject failed (Win32 error {api.last_error()})"
        else:
            wait_error = ""
        code_ref = c_uint32(STILL_ACTIVE)
        api.GetExitCodeProcess(proc, byref(code_ref))
        acct = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        got_acct = bool(api.QueryInformationJobObject(job, JobObjectBasicAccountingInformation, byref(acct), sizeof(acct), None))
        cpu_s = acct.TotalUserTime / 1e7 if got_acct else 0.0
        api.TerminateJobObject(job, EXIT_TIMEOUT)          # Unconditional: kills any descendant holding pipes open
        job_terminated = True

        # 7) Collect output streams
        for t, h in zip(read_threads, (out_parent, err_parent)):
            t.join(5.0)
            if t.is_alive():
                api.CancelIoEx(h, None)
                t.join(2.0)
        if write_thread is not None:
            write_thread.join(2.0)
        stdout, stderr = _decode(out_chunks), _decode(err_chunks)
        exe_base = ntpath.basename(_strip_win_prefix(req.exe)).lower()
        if _is_python_interpreter_name(exe_base) and "Failed to find real location of " in stderr:
            stderr = _strip_py314_realpath_warn(stderr)
        exit_code = EXIT_TIMEOUT if timed_out else int(code_ref.value)
        notes = []
        if wait_error:
            notes.append(wait_error)
        if timed_out and not wait_error:
            notes.append(f"Timed out after {req.timeout}s (job object terminated; all child processes killed).")
        if not timed_out and exit_code != 0 and cpu_s >= (req.timeout + CPU_GRACE_SECONDS) - 0.5:
            notes.append(f"CPU time limit reached ({req.timeout + CPU_GRACE_SECONDS}s of CPU). Use less computation.")
        if "MemoryError" in stderr:
            notes.append(f"Memory limit reached ({req.memory_mb} MB). Reduce memory usage or increase --mem / memory_limit_mb.")
        if not timed_out and exit_code == 101 and req.max_processes == 1 and _is_python_interpreter_name(exe_base):
            notes.append(
                "Hint: Windows Python virtual environment (venv) launchers spawn the base interpreter as a child process "
                "and require --max-procs 2 (or max_processes >= 2)."
            )
        # Diagnostic hint when a non-Python binary fails due to missing sibling DLLs or desktop/UI DLL init under AppContainer
        if not timed_out and exit_code != 0 and not _is_python_interpreter_name(exe_base):
            u_rc = exit_code & 0xFFFFFFFF
            if u_rc in (STATUS_DLL_NOT_FOUND, STATUS_DLL_INIT_FAILED) or exit_code in (5, 126) or "No module named" in stderr or "DLL" in stderr:
                exe_parent = ntpath.dirname(_strip_win_prefix(req.exe))
                parent_covered = any(_within(exe_parent, g) for g in req.granted_dirs if g)
                if not parent_covered:
                    notes.append(
                        f"Hint: non-Python binary '{exe_base}' receives read access only to its own executable file by default. "
                        f"If it needs sibling DLLs or runtime libraries, pass --ro-bind \"{exe_parent}\" (or read_dirs=[...])."
                    )
                elif u_rc == STATUS_DLL_INIT_FAILED:
                    notes.append(
                        f"Hint: '{exe_base}' exited with 0xC0000142 (STATUS_DLL_INIT_FAILED) even though \"{exe_parent}\" is already bound. "
                        f"It likely links desktop/UI DLLs (such as USER32.dll or SHELL32.dll, e.g. node.exe or GUI apps) that require WinSta0 "
                        f"and cannot initialize as a guest inside a zero-capability AppContainer."
                    )
        if notes:
            stderr = (stderr + "\n" if stderr and not stderr.endswith("\n") else stderr) + "\n".join(notes)
        return _Result(stdout, stderr, exit_code, timed_out)
    finally:
        # Both success and failure paths: ensure job is terminated, cancel stalled pipe I/O, and zero handles leak
        if job and not job_terminated and job in open_handles:
            try:
                api.TerminateJobObject(job, EXIT_SANDBOX)
            except Exception:  # noqa: BLE001
                pass
        if threads and any(t.is_alive() for t in threads):
            with lock:
                cancel_handles = [
                    h for h in (
                        out_parent,
                        err_parent,
                        in_parent if (write_thread is not None and write_thread.is_alive()) else 0,
                    )
                    if h and h in open_handles
                ]
            for h in cancel_handles:
                try:
                    api.CancelIoEx(h, None)
                except Exception:  # noqa: BLE001
                    pass
        for t in threads:
            if t.is_alive():
                t.join(1.0)
        if attr is not None:
            try:
                attr.close()
            except Exception:  # noqa: BLE001
                pass
        with lock:
            leftovers = list(open_handles)
        for h in leftovers:
            try:
                release(h)
            except Exception:  # noqa: BLE001
                pass


# ============================= Public API (General bwrap-inspired + Python API) =============================
def is_supported() -> bool:
    return _IS_WINDOWS


def _winenv(name: str):
    """Reads standard Windows system environment variables without exposing package-specific variables."""
    return os.environ.get(name)


def _base_env(scratch: str) -> dict:
    root = _winenv("SystemRoot") or _winenv("windir") or r"C:\Windows"
    drive = ntpath.splitdrive(root)[0] or "C:"
    prog_data = _winenv("ProgramData") or r"C:\ProgramData"
    return {
        "SystemRoot": root,
        "windir": root,
        "SYSTEMDRIVE": drive,
        "ProgramData": prog_data,
        "ALLUSERSPROFILE": prog_data,
        "PATH": f"{root}\\System32;{root}",
        "TEMP": scratch,
        "TMP": scratch,
        "HOME": scratch,
        "USERPROFILE": scratch,
        "LOCALAPPDATA": scratch,
        "APPDATA": scratch,
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _resolve_target_path(raw_path: str) -> str:
    """Resolves the real target path via os.path.realpath while expanding DOS 8.3 names and stripping extended prefixes."""
    clean = _strip_win_prefix(raw_path)
    expanded = _expand_dos83_lexical(clean)
    drive, _ = ntpath.splitdrive(expanded)
    if bool(drive) and not _IS_WINDOWS:
        return ntpath.normpath(expanded)
    try:
        return _strip_win_prefix(os.path.realpath(expanded))
    except (OSError, ValueError):
        return os.path.abspath(expanded)


def _mirror_include_site_packages(override=None) -> bool:
    """Returns True only when the caller explicitly opts into mirroring global Lib\\site-packages."""
    if override is not None:
        return bool(override)
    return os.environ.get("WIN_WRAP_MIRROR_SITE_PACKAGES", "").strip().lower() in ("1", "true", "yes", "on")


def _fnv1a_hex(sig: str) -> str:
    """Computes a deterministic 64-bit FNV-1a lowercase hex digest (16 chars)."""
    h = 0xCBF29CE484222327
    for b in sig.encode("utf-8", errors="replace"):
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def _mirror_key(src_real: str, include_site_packages=None) -> str:
    """Computes a deterministic FNV-1a cache key from canonical source path, python.exe size/mtime, and site-packages mode."""
    inc_sp = _mirror_include_site_packages(include_site_packages)
    sig = _nt(src_real)
    for exe_name in ("python.exe", "python3.exe"):
        py_path = os.path.join(src_real, exe_name)
        try:
            st = os.stat(py_path)
            sig = f"{sig}|{exe_name}|{st.st_size}|{st.st_mtime_ns}"
            break
        except OSError:
            continue
    sig = f"{sig}|sp={1 if inc_sp else 0}"
    digest = _fnv1a_hex(sig)
    raw_base = ntpath.basename(src_real) or "python"
    base = "".join(c if (c.isalnum() or c in "._-") else "_" for c in raw_base)
    while "__" in base:
        base = base.replace("__", "_")
    base = base.strip("_") or "python"
    return f"{base}_{digest}"


def _is_mirror_ready(mirror_dir: str) -> bool:
    """Returns True when a staged user-owned Python mirror completed and is ready for reuse."""
    return bool(mirror_dir and os.path.isdir(mirror_dir) and os.path.isfile(os.path.join(mirror_dir, ".winsbx_mirror_ok")))


def _find_ready_mirror(src_root: str, include_site_packages=None) -> str:
    """Returns an existing ready mirror directory for src_root from memory or STATE_DIR\\py_mirror, or ''."""
    src_real = _resolve_target_path(src_root)
    src_key = _nt(src_real)
    want_name = _mirror_key(src_real, include_site_packages)
    with _MIRROR_LOCK:
        cached = _MIRRORED_ROOTS.get(src_key)
        if cached and ntpath.basename(cached) == want_name and _is_mirror_ready(cached):
            return cached
        cand = os.path.join(STATE_DIR, "py_mirror", want_name)
        if _is_mirror_ready(cand):
            _MIRRORED_ROOTS[src_key] = cand
            return cand
    return ""


def _grant_aap_read_on_dir(api, target_dir: str, acl=None) -> None:
    """Grants inheritable Read & Execute to ALL APPLICATION PACKAGES (and optional mocked acl) on a user-owned dir."""
    if api is not None and hasattr(api, "ConvertStringSidToSidW") and hasattr(api, "SetNamedSecurityInfoW"):
        aap_acl = _AclManager(api, 0, persist=False)
        try:
            aap_acl.sid = aap_acl._aap
            aap_acl.ensure(target_dir, "r", persist=False)
        finally:
            _unrecord_grant(target_dir, persist=False)
            aap_acl.close()
    elif acl is not None:
        acl.ensure(target_dir, "r")


def _copy_file_preserve_mtime(src_file: str, dst_file: str, stat_res=None) -> None:
    """Copies a file via shutil.copyfile so it inherits dst_dir's DACL, preserving source atime/mtime for .pyc freshness."""
    import shutil
    shutil.copyfile(src_file, dst_file)
    try:
        st = stat_res if stat_res is not None else os.stat(src_file)
        os.utime(dst_file, ns=(st.st_atime_ns, st.st_mtime_ns))
    except OSError:
        pass


def _copy_subdir_filtered(src_dir: str, dst_dir: str, skip_top=frozenset()) -> None:
    """Recursively copies a Python runtime subdirectory (including __pycache__) preserving mtimes so -B reuses .pyc."""
    os.makedirs(dst_dir, exist_ok=True)
    with os.scandir(src_dir) as it:
        for entry in it:
            low = entry.name.lower()
            if entry.is_dir(follow_symlinks=True):
                if low in skip_top:
                    continue
                _copy_subdir_filtered(entry.path, os.path.join(dst_dir, entry.name))
            elif entry.is_file(follow_symlinks=True):
                if not low.endswith(".pdb"):
                    _copy_file_preserve_mtime(entry.path, os.path.join(dst_dir, entry.name), entry.stat(follow_symlinks=True))


def _copy_python_runtime_tree(src_root: str, dst_root: str, include_site_packages=None) -> None:
    """Copies essential Python runtime files (top-level bins/DLLs, DLLs/, Lib/ minus test/idlelib/turtledemo/ensurepip and by default site-packages)."""
    inc_sp = _mirror_include_site_packages(include_site_packages)
    lib_skip = _MIRROR_SKIP_LIB_TOP_WITH_SITE if inc_sp else _MIRROR_SKIP_LIB_TOP
    with os.scandir(src_root) as it:
        for entry in it:
            low = entry.name.lower()
            if entry.is_file(follow_symlinks=True):
                if not low.endswith(".pdb"):
                    _copy_file_preserve_mtime(entry.path, os.path.join(dst_root, entry.name), entry.stat(follow_symlinks=True))
            elif entry.is_dir(follow_symlinks=True) and low in ("dlls", "lib"):
                _copy_subdir_filtered(
                    entry.path,
                    os.path.join(dst_root, entry.name),
                    skip_top=(lib_skip if low == "lib" else frozenset()),
                )


def _stage_python_runtime_mirror(src_root: str, api=None, acl=None, include_site_packages=None) -> str:
    """Creates or reuses a user-owned read-only Python runtime mirror under STATE_DIR\\py_mirror with ALL APPLICATION PACKAGES (RX).
    Excludes global Lib\\site-packages by default for fast ~1-2s cold builds (opt-in via WIN_WRAP_MIRROR_SITE_PACKAGES=1).
    Used automatically both when SetNamedSecurityInfoW fails on non-admin roots (e.g. C:\\Python3xx)
    and proactively under isolate_session=True when a Python root lacks default ALL APPLICATION PACKAGES (RX)."""
    src_real = _resolve_target_path(src_root)
    src_key = _nt(src_real)
    inc_sp = _mirror_include_site_packages(include_site_packages)
    key_name = _mirror_key(src_real, inc_sp)
    with _MIRROR_LOCK:
        cached = _MIRRORED_ROOTS.get(src_key)
        if cached and ntpath.basename(cached) == key_name and _is_mirror_ready(cached):
            return cached
        mirror_base = os.path.join(STATE_DIR, "py_mirror")
        os.makedirs(mirror_base, exist_ok=True)
        mirror_dir = os.path.join(mirror_base, key_name)
        lock_file = os.path.join(_TEMP_DIR, f".winsbx_pymirror_{key_name}.lock")
        with _InterProcessLock(lock_file, exclusive=True, api=api):
            if _is_mirror_ready(mirror_dir):
                if acl is not None:
                    _grant_aap_read_on_dir(api, mirror_dir, acl=acl)
                _MIRRORED_ROOTS[src_key] = mirror_dir
                return mirror_dir
            staging_dir = f"{mirror_dir}.tmp_{os.getpid()}_{threading.get_ident()}"
            _rmtree(staging_dir)
            try:
                os.makedirs(staging_dir, exist_ok=True)
                # Grant inheritable RX before copying so every file/folder inherits the ACE at creation time.
                _grant_aap_read_on_dir(api, staging_dir, acl=acl)
                _copy_python_runtime_tree(src_real, staging_dir, include_site_packages=inc_sp)
                marker = os.path.join(staging_dir, ".winsbx_mirror_ok")
                with open(marker, "w", encoding="utf-8") as f:
                    f.write(src_real + "\n")
                if os.path.exists(mirror_dir):
                    _rmtree(mirror_dir)
                os.replace(staging_dir, mirror_dir)
                _grant_aap_read_on_dir(api, mirror_dir, acl=None)
            finally:
                if os.path.exists(staging_dir):
                    _rmtree(staging_dir)
            _MIRRORED_ROOTS[src_key] = mirror_dir
            return mirror_dir


def _rewrite_venv_cfg_text(text: str, mirrored_map: dict) -> tuple:
    """Rewrites home/executable lines in pyvenv.cfg when their target points inside a mirrored Python root."""
    out_lines = []
    changed = False
    for line in text.splitlines(keepends=True):
        nl = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
        body = line[:-len(nl)] if nl else line
        k, sep, v = body.partition("=")
        k_low = k.strip().lower()
        val = v.strip()
        new_body = body
        if sep and k_low in ("home", "executable") and val:
            val_real = _resolve_target_path(val)
            for orig_d, mirror_d in mirrored_map.values():
                orig_real = _resolve_target_path(orig_d)
                if _within(val_real, orig_real):
                    rel = ntpath.relpath(val_real, orig_real)
                    target_val = mirror_d if rel in (".", "") else ntpath.join(mirror_d, rel)
                    if target_val != val:
                        new_body = f"{k.strip()} = {target_val}"
                        changed = True
                    break
        out_lines.append(new_body + nl)
    return "".join(out_lines), changed


def _venv_cfg_backup_dir() -> str:
    return os.path.join(STATE_DIR, "venv_cfg_backups")


def _venv_cfg_lock_path(cfg_hash: str) -> str:
    return os.path.join(_TEMP_DIR, f".winsbx_venvcfg_{cfg_hash}.lock")


def _write_bytes_durable(filepath: str, data: bytes) -> None:
    """Atomically writes raw bytes via temp file + flush + os.fsync + os.replace."""
    parent = os.path.dirname(filepath)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{filepath}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, filepath)
    except OSError:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _read_venv_cfg_meta(meta_path: str) -> tuple:
    """Reads (cfg_path, [pid, ...]) from a pyvenv.cfg backup metadata file."""
    if not os.path.isfile(meta_path):
        return "", []
    try:
        with open(meta_path, encoding="utf-8", errors="replace") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
    except OSError:
        return "", []
    if not lines:
        return "", []
    cfg_path = lines[0]
    pids = []
    for raw in lines[1:]:
        if raw.isdigit():
            val = int(raw)
            if val > 0 and val not in pids:
                pids.append(val)
    return cfg_path, pids


def _cleanup_venv_cfg_backup_files(meta_path: str, orig_path: str) -> None:
    for fp in (meta_path, orig_path):
        if os.path.exists(fp):
            try:
                os.unlink(fp)
            except OSError:
                pass


def _pin_active_venv_cfg_mirrors(exe: str) -> list:
    """Pins any already-active pyvenv.cfg mirror refcount for `exe` BEFORE `_exe_roots` reads pyvenv.cfg.
    Guarantees a concurrent thread releasing the mirror cannot restore pyvenv.cfg out from under this run."""
    exe_dir = ntpath.dirname(_resolve_target_path(exe))
    cands = (ntpath.join(exe_dir, "pyvenv.cfg"), ntpath.join(ntpath.dirname(exe_dir), "pyvenv.cfg"))
    pinned = []
    with _VENV_CFG_LOCK:
        for cfg_cand in cands:
            key = _nt(cfg_cand)
            entry = _VENV_CFG_REFS.get(key)
            if entry is not None:
                entry[2] += 1
                pinned.append(key)
    return pinned


def _acquire_venv_cfg_mirror(cfg_path: str, mirrored_map: dict, api=None) -> str:
    """Temporarily updates pyvenv.cfg so Windows venvlauncher resolves an un-grantable base interpreter via its mirror.
    Guarded by an inter-process lock and backed up durably under STATE_DIR\\venv_cfg_backups before any mutation."""
    if not cfg_path or not os.path.isfile(cfg_path):
        return ""
    key = _nt(cfg_path)
    cfg_hash = _fnv1a_hex(key)
    my_pid = os.getpid()
    with _VENV_CFG_LOCK:
        entry = _VENV_CFG_REFS.get(key)
        if entry is not None:
            entry[2] += 1
            return key
        if not mirrored_map:
            return ""
        bdir = _venv_cfg_backup_dir()
        meta_path = os.path.join(bdir, f"{cfg_hash}.meta")
        orig_path = os.path.join(bdir, f"{cfg_hash}.orig")
        lock_path = _venv_cfg_lock_path(cfg_hash)
        with _InterProcessLock(lock_path, exclusive=True, api=api):
            orig_bytes = None
            existing_pids = []
            if os.path.isfile(orig_path):
                try:
                    with open(orig_path, "rb") as f:
                        orig_bytes = f.read()
                    meta_cfg, raw_pids = _read_venv_cfg_meta(meta_path)
                    existing_pids = [p for p in raw_pids if p == my_pid or _is_pid_alive(p)]
                    if meta_cfg:
                        cfg_path = meta_cfg
                except OSError:
                    orig_bytes = None
                    existing_pids = []
            if orig_bytes is None:
                try:
                    with open(cfg_path, "rb") as f:
                        orig_bytes = f.read()
                except OSError:
                    return ""
                created_backup = True
            else:
                created_backup = False
            new_text, changed = _rewrite_venv_cfg_text(orig_bytes.decode("utf-8", errors="replace"), mirrored_map)
            if not changed:
                if not created_backup and not existing_pids:
                    try:
                        _write_bytes_durable(cfg_path, orig_bytes)
                        _cleanup_venv_cfg_backup_files(meta_path, orig_path)
                    except OSError:
                        pass
                return ""
            pids_out = list(dict.fromkeys(existing_pids + [my_pid]))
            try:
                os.makedirs(bdir, exist_ok=True)
                if created_backup:
                    _write_bytes_durable(orig_path, orig_bytes)
                _atomic_write_lines(meta_path, [cfg_path] + [str(p) for p in pids_out])
            except OSError:
                if created_backup:
                    _cleanup_venv_cfg_backup_files(meta_path, orig_path)
                return ""
            new_bytes = new_text.encode("utf-8")
            tmp_cfg = f"{cfg_path}.{my_pid}.{threading.get_ident()}.tmp"
            cfg_dir = os.path.dirname(cfg_path) or "."
            try:
                with _AclPathLock(cfg_dir, api=api):
                    with open(tmp_cfg, "wb") as f:
                        f.write(new_bytes)
                    os.replace(tmp_cfg, cfg_path)
            except (OSError, SandboxError):
                try:
                    if os.path.exists(tmp_cfg):
                        os.unlink(tmp_cfg)
                except OSError:
                    pass
                if created_backup:
                    _cleanup_venv_cfg_backup_files(meta_path, orig_path)
                elif existing_pids:
                    try:
                        _atomic_write_lines(meta_path, [cfg_path] + [str(p) for p in existing_pids])
                    except OSError:
                        pass
                return ""
            _VENV_CFG_REFS[key] = [cfg_path, orig_bytes, 1, cfg_hash]
            return key


def _release_venv_cfg_mirrors(held_keys: list, api=None) -> None:
    """Restores any temporarily patched pyvenv.cfg files when the last in-process and cross-process holder finishes."""
    my_pid = os.getpid()
    for key in held_keys:
        with _VENV_CFG_LOCK:
            entry = _VENV_CFG_REFS.get(key)
            if entry is None:
                continue
            entry[2] -= 1
            if entry[2] > 0:
                continue
            _VENV_CFG_REFS.pop(key, None)
            cfg_path, orig_bytes, _, cfg_hash = entry
            bdir = _venv_cfg_backup_dir()
            meta_path = os.path.join(bdir, f"{cfg_hash}.meta")
            orig_path = os.path.join(bdir, f"{cfg_hash}.orig")
            lock_path = _venv_cfg_lock_path(cfg_hash)
            with _InterProcessLock(lock_path, exclusive=True, api=api):
                meta_cfg, raw_pids = _read_venv_cfg_meta(meta_path)
                other_live = [p for p in raw_pids if p != my_pid and _is_pid_alive(p)]
                if other_live:
                    try:
                        _atomic_write_lines(meta_path, [meta_cfg or cfg_path] + [str(p) for p in other_live])
                    except OSError:
                        pass
                    continue
                restore_bytes = orig_bytes
                if os.path.isfile(orig_path):
                    try:
                        with open(orig_path, "rb") as f:
                            restore_bytes = f.read()
                    except OSError:
                        pass
                tmp_cfg = f"{cfg_path}.{my_pid}.{threading.get_ident()}.restore.tmp"
                cfg_dir = os.path.dirname(cfg_path) or "."
                try:
                    with _AclPathLock(cfg_dir, api=api):
                        with open(tmp_cfg, "wb") as f:
                            f.write(restore_bytes)
                        os.replace(tmp_cfg, cfg_path)
                    _cleanup_venv_cfg_backup_files(meta_path, orig_path)
                except (OSError, SandboxError):
                    try:
                        if os.path.exists(tmp_cfg):
                            os.unlink(tmp_cfg)
                    except OSError:
                        pass


def _recover_venv_cfg_backups(api=None, pid_alive_fn=None) -> list:
    """Recovers orphaned pyvenv.cfg backups in STATE_DIR\\venv_cfg_backups whose holder PIDs are dead."""
    bdir = _venv_cfg_backup_dir()
    if not os.path.isdir(bdir):
        return []
    check_alive = pid_alive_fn or _is_pid_alive
    problems = []
    try:
        entries = list(os.listdir(bdir))
    except OSError:
        return problems
    for fname in entries:
        if not fname.endswith(".meta"):
            continue
        cfg_hash = fname[:-5]
        meta_path = os.path.join(bdir, fname)
        orig_path = os.path.join(bdir, f"{cfg_hash}.orig")
        lock_path = _venv_cfg_lock_path(cfg_hash)
        try:
            with _InterProcessLock(lock_path, exclusive=True, api=api):
                if not os.path.isfile(meta_path):
                    continue
                cfg_path, pids = _read_venv_cfg_meta(meta_path)
                live_pids = [p for p in pids if check_alive(p)]
                if live_pids:
                    if live_pids != pids and cfg_path:
                        try:
                            _atomic_write_lines(meta_path, [cfg_path] + [str(p) for p in live_pids])
                        except OSError:
                            pass
                    continue
                if cfg_path and os.path.isfile(orig_path) and os.path.isdir(os.path.dirname(cfg_path)):
                    with open(orig_path, "rb") as f:
                        orig_bytes = f.read()
                    _write_bytes_durable(cfg_path, orig_bytes)
                _cleanup_venv_cfg_backup_files(meta_path, orig_path)
        except OSError as e:
            problems.append(f"pyvenv.cfg recovery ({cfg_hash}): {e}")
    return problems


def _dedup_ancestors(paths: list) -> list:
    """Removes entries already covered by an existing directory ancestor in `paths` so (OI)(CI) inheritance avoids duplicate child ACL edits."""
    if len(paths) <= 1:
        return list(paths)
    items = [(p, _canonical(p), os.path.isdir(p)) for p in paths]
    items.sort(key=lambda x: (len(x[1]), 0 if x[2] else 1))
    kept = []
    kept_dirs = []
    for p, canon, is_dir in items:
        if any(_within_canon(canon, dc) for dc in kept_dirs):
            continue
        kept.append(p)
        if is_dir:
            kept_dirs.append(canon)
    return kept


def run_process_windows(cmd_args, cwd: str = None, timeout: int = DEFAULT_TIMEOUT, memory_limit_mb: int = DEFAULT_MEMORY_MB,
                        max_processes: int = DEFAULT_MAX_PROCESSES, read_dirs=(), write_dirs=(), env: dict = None,
                        stdin_data=None, *, profile_name: str = None, isolate_session: bool = False,
                        _api=None, _profile=None, _acl=None, _allowed_exe_roots=None) -> tuple:
    """Runs any Windows executable or command isolated in an AppContainer and Job Object (inspired by Linux bwrap).
    Always returns (stdout, stderr, exit_code) as explicit strings/int; never raises exceptions.

    cmd_args        Argument list [exe, arg1, ...] or a Windows command-line string.
    cwd             Existing writable working directory (fail-closed if missing). None -> auto-deleted temp dir.
    timeout         Wall-clock timeout in seconds (1..120).
    memory_limit_mb Per-process and per-job committed memory cap in MB (64..4096).
    max_processes   Max concurrent processes in the job (default 2 to block fork bombs; up to 64).
    read_dirs       Extra read/execute directories (--ro-bind). Non-Python binaries only get [exe] automatically.
    write_dirs      Extra read/write/delete directories (--bind).
    env             Extra environment variables merged onto the sanitized base environment.
    stdin_data      str or bytes piped to child stdin before closing the pipe.
    profile_name    Custom AppContainer profile name, or pass isolate_session=True for a unique ephemeral SID per run.
    """
    global _ACTIVE_RUNS
    with _RUNS_LOCK:
        _ACTIVE_RUNS += 1
    active_shared_lock = None
    run_api = None
    scratch, owned = None, False
    ephemeral_profile = None
    ephemeral_name = None
    ephemeral_acl = None
    ephemeral_granted: list = []
    shared_acls_to_rollback: list = []
    held_venv_cfgs: list = []
    try:
        if _api is None and not _IS_WINDOWS:
            return "", "Sandbox unavailable: win_sandbox needs Windows (sys.platform == 'win32').", EXIT_UNSUPPORTED
        # First line of defense before validating paths, modifying ACLs, or creating profiles: acquire shared active lock
        lock_api = _api if (_api is not None and hasattr(_api, "LockFileEx")) else (_api_singleton() if _IS_WINDOWS else None)
        active_shared_lock, got_shared = _acquire_active_shared_lock(api=lock_api)
        if not got_shared:
            return "", "Sandbox unavailable: a global cleanup operation is currently in progress, please retry.", EXIT_SANDBOX

        if isinstance(cmd_args, str):
            argv = _split_cmdline_win(cmd_args)
        elif isinstance(cmd_args, (list, tuple)):
            argv = [str(a) for a in cmd_args]
        else:
            raise SandboxError("cmd_args must be a sequence of arguments or a command string")
        if not argv or not argv[0]:
            raise SandboxError("cmd_args is empty: no executable specified")

        if ("\\" in argv[0]) or ("/" in argv[0]) or (":" in argv[0]):
            _validate_raw_path(argv[0])
        exe = _resolve_executable(argv[0])
        argv[0] = exe
        if "\\windowsapps\\" in exe.lower():
            raise SandboxError("Microsoft Store binary (WindowsApps alias) cannot run inside an AppContainer; use a standard win32 executable")
        if _IS_WINDOWS and not _is_pe_file(exe):
            raise SandboxError(f"refusing non-executable file (missing PE MZ header): {exe}")
        if _allowed_exe_roots is not None and not _path_in_allowed_exe_roots(exe, _allowed_exe_roots):
            raise SandboxError(f"refusing executable outside allowed policy roots: {exe}")

        timeout = _clamp(timeout, 1, HARD_MAX_TIMEOUT, DEFAULT_TIMEOUT)
        mem = _clamp(memory_limit_mb, MIN_MEMORY_MB, HARD_MAX_MEMORY_MB, DEFAULT_MEMORY_MB)
        procs = _clamp(max_processes, MIN_MAX_PROCESSES, HARD_MAX_PROCESSES, DEFAULT_MAX_PROCESSES)

        if stdin_data is None:
            stdin_bytes = b""
        elif isinstance(stdin_data, bytes):
            stdin_bytes = stdin_data
        elif isinstance(stdin_data, bytearray):
            stdin_bytes = bytes(stdin_data)
        else:
            stdin_bytes = str(stdin_data).encode("utf-8")

        if cwd:
            scratch_key = check_write_root(cwd)
            if not os.path.exists(cwd):
                raise SandboxError(f"working directory does not exist: {cwd}")
            if not os.path.isdir(cwd):
                raise SandboxError(f"working directory is not a directory: {cwd}")
            scratch = _resolve_target_path(cwd)
            if _is_link_or_junction(scratch):
                check_write_root(scratch)
        else:
            scratch = os.path.join(_TEMP_DIR_REAL, f"winsbx_{os.getpid()}_{os.urandom(4).hex()}")
            os.mkdir(scratch)
            scratch_key = ntpath.normcase(scratch)
            owned = True
            with _GRANT_LOCK:
                _OWN_SCRATCH_DIRS.add(scratch)
        seen_w = {scratch_key}
        writes = [scratch]
        for d in write_dirs:
            kw = check_write_root(d)
            real_w = _resolve_target_path(d)
            if _is_link_or_junction(real_w):
                check_write_root(real_w)
            if kw not in seen_w:
                seen_w.add(kw)
                os.makedirs(real_w, exist_ok=True)
                writes.append(real_w)
        writes = _dedup_ancestors(writes)
        write_dir_canons = [_canonical(w) for w in writes if os.path.isdir(w)]

        is_py_exe = _is_python_interpreter_name(ntpath.basename(_strip_win_prefix(exe)))
        if is_py_exe:
            held_venv_cfgs.extend(_pin_active_venv_cfg_mirrors(exe))
        seen_exe = set()
        raw_exe_reads = []
        for r in _exe_roots(exe):
            if _allowed_exe_roots is not None and not _path_in_allowed_exe_roots(r, _allowed_exe_roots):
                raise SandboxError(f"refusing executable/pyvenv.cfg root outside allowed policy roots: {r}")
            kr = check_read_root(r)
            if kr not in seen_exe:
                seen_exe.add(kr)
                raw_exe_reads.append(_resolve_target_path(r))
        seen_extra = set()
        raw_extra_reads = []
        for r in read_dirs:
            kr = check_read_root(r)
            if kr not in seen_exe and kr not in seen_extra:
                seen_extra.add(kr)
                raw_extra_reads.append(_resolve_target_path(r))
        granted_dirs_hint = tuple(d for d in (raw_extra_reads + writes) if d and os.path.isdir(d))

        # Ancestor deduplication: drop read paths already covered by a writable or readable directory ancestor
        # (never drop a Python base interpreter root that has Lib+DLLs and may require py_mirror).
        def _is_py_mirror_root(p: str) -> bool:
            return is_py_exe and os.path.isdir(os.path.join(p, "Lib")) and os.path.isdir(os.path.join(p, "DLLs"))

        extra_reads = _dedup_ancestors([d for d in raw_extra_reads if not any(_within_canon(_canonical(d), wc) for wc in write_dir_canons)])
        extra_dir_canons = [_canonical(d) for d in extra_reads if os.path.isdir(d)]
        exe_reads = []
        for d in raw_exe_reads:
            kd = _canonical(d)
            if not _is_py_mirror_root(d) and (
                any(_within_canon(kd, wc) for wc in write_dir_canons)
                or any(_within_canon(kd, ec) for ec in extra_dir_canons)
            ):
                continue
            exe_reads.append(d)
        exe_reads = _dedup_ancestors(exe_reads)
        exe_dir_canons = [_canonical(d) for d in exe_reads if os.path.isdir(d)]
        extra_reads = [d for d in extra_reads if not any(_within_canon(_canonical(d), ec) for ec in exe_dir_canons)]
        reads = exe_reads + extra_reads

        api = _api or _api_singleton()
        run_api = api
        use_ephemeral = bool(isolate_session or (profile_name and profile_name != PROFILE_NAME))
        ephemeral_from_pool = False
        ephemeral_paths_recorded = False
        persistent_ephemeral_paths = list(dict.fromkeys(reads + [w for w in writes if not (owned and w == scratch)]))
        if _profile is not None:
            profile = _profile
            if use_ephemeral:
                ephemeral_name = profile_name or _generate_session_profile_name()
                _record_session_profile(ephemeral_name, persistent_ephemeral_paths)
                ephemeral_paths_recorded = True
                use_ephemeral = False
        elif use_ephemeral:
            allow_pool = (_api is None and not profile_name)
            if allow_pool:
                ephemeral_name, ephemeral_profile, ephemeral_from_pool = _acquire_ephemeral_profile(
                    api, persistent_ephemeral_paths, allow_pool=True
                )
                ephemeral_paths_recorded = False
            else:
                ephemeral_name = profile_name or _generate_session_profile_name()
                _record_session_profile(ephemeral_name, persistent_ephemeral_paths)
                ephemeral_paths_recorded = True
                ephemeral_profile = _AppContainerProfile(api, ephemeral_name)
            profile = ephemeral_profile
        else:
            profile = _profile_singleton(api)

        acl = _acl or _AclManager(api, profile.sid)
        if use_ephemeral and _acl is None:
            ephemeral_acl = acl
            with _GRANT_LOCK:
                _OWN_EPHEMERAL_SESSIONS[ephemeral_name] = (ephemeral_profile, ephemeral_acl, ephemeral_granted)
        elif not use_ephemeral:
            shared_acls_to_rollback.append((acl, _acl is None))
        if hasattr(acl, "persist"):
            acl.persist = not use_ephemeral
        mirrored_map: dict = {}

        def _ensure_recorded_before_persistent_grant(path_to_record: str) -> None:
            nonlocal ephemeral_paths_recorded
            if use_ephemeral and not ephemeral_paths_recorded:
                _record_session_profile(ephemeral_name, persistent_ephemeral_paths or [path_to_record])
                ephemeral_paths_recorded = True

        for d in exe_reads:
            cached_mirror = _find_ready_mirror(d) if (_acl is None and is_py_exe) else (_MIRRORED_ROOTS.get(_nt(d)) if is_py_exe else "")
            if _is_mirror_ready(cached_mirror):
                granted_own = acl.ensure(cached_mirror, "r")
                mirrored_map[_nt(d)] = (d, cached_mirror)
                if use_ephemeral and granted_own is not False:
                    ephemeral_granted.append(cached_mirror)
                continue
            if use_ephemeral and _acl is None and is_py_exe and os.path.isdir(os.path.join(d, "Lib")) and os.path.isdir(os.path.join(d, "DLLs")):
                try:
                    ephem_mask, _, ephem_deny = (acl._masks(d) + (0,))[:3]
                except SandboxError:
                    ephem_mask, ephem_deny = 0, 0
                if not (ephem_deny & READ_MASK) and (ephem_mask & READ_MASK) != READ_MASK:
                    mirror_d = _stage_python_runtime_mirror(d, api, acl=acl)
                    granted_own = acl.ensure(mirror_d, "r")
                    mirrored_map[_nt(d)] = (d, mirror_d)
                    if granted_own is not False:
                        ephemeral_granted.append(mirror_d)
                    continue
            try:
                if use_ephemeral and not ephemeral_paths_recorded and _acl is None:
                    try:
                        cur_m, _, _ = (acl._masks(d) + (0,))[:3]
                    except SandboxError:
                        cur_m = 0
                    if (cur_m & READ_MASK) != READ_MASK:
                        _ensure_recorded_before_persistent_grant(d)
                granted_own = acl.ensure(d, "r")
                if use_ephemeral and granted_own is not False:
                    ephemeral_granted.append(d)
            except SandboxError as e:
                if is_py_exe and "SetNamedSecurityInfoW" in str(e) and "explicit DENY ACE" not in str(e) and os.path.isdir(d):
                    mirror_d = _stage_python_runtime_mirror(d, api, acl=acl)
                    granted_own = acl.ensure(mirror_d, "r")
                    mirrored_map[_nt(d)] = (d, mirror_d)
                    if use_ephemeral and granted_own is not False:
                        ephemeral_granted.append(mirror_d)
                else:
                    raise
        for d in extra_reads:
            if _nt(d) in mirrored_map:
                eff_d = mirrored_map[_nt(d)][1]
            else:
                eff_d = d
            if use_ephemeral and not ephemeral_paths_recorded:
                _ensure_recorded_before_persistent_grant(eff_d)
            granted_own = acl.ensure(eff_d, "r")
            if use_ephemeral and granted_own is not False:
                ephemeral_granted.append(eff_d)
        for d in writes:
            is_temp_scratch = owned and d == scratch
            if use_ephemeral and not is_temp_scratch and not ephemeral_paths_recorded:
                _ensure_recorded_before_persistent_grant(d)
            if hasattr(acl, "persist"):
                acl.persist = (not use_ephemeral) and (not is_temp_scratch)
            acl.ensure(d, "w")
            if use_ephemeral and not is_temp_scratch:
                ephemeral_granted.append(d)

        if is_py_exe and mirrored_map:
            exe_real = _resolve_target_path(exe)
            for orig_d, mirror_d in mirrored_map.values():
                orig_real = _resolve_target_path(orig_d)
                if _within(exe_real, orig_real):
                    rel = ntpath.relpath(exe_real, orig_real)
                    cand_exe = mirror_d if rel in (".", "") else ntpath.join(mirror_d, rel)
                    if os.path.isfile(cand_exe):
                        exe = cand_exe
                        argv[0] = cand_exe
                        break
            exe_dir_cur = ntpath.dirname(_resolve_target_path(exe))
            for cfg_cand in (ntpath.join(exe_dir_cur, "pyvenv.cfg"), ntpath.join(ntpath.dirname(exe_dir_cur), "pyvenv.cfg")):
                if _nt(cfg_cand) in held_venv_cfgs:
                    continue
                held_key = _acquire_venv_cfg_mirror(cfg_cand, mirrored_map, api=api)
                if held_key:
                    held_venv_cfgs.append(held_key)

        child_env = _base_env(scratch)
        child_env.update(env or {})
        req = _Request(exe, argv, stdin_bytes, timeout, mem, procs, scratch, child_env, granted_dirs=granted_dirs_hint)
        try:
            res = _execute(api, req, profile)
        except SandboxError as e:
            if not use_ephemeral and _profile is None and f"CreateProcessW failed (Win32 error {ERROR_FILE_NOT_FOUND}:" in str(e):
                for s_acl, owns_s in reversed(shared_acls_to_rollback):
                    if hasattr(s_acl, "rollback_newly_granted"):
                        s_acl.rollback_newly_granted()
                    if owns_s:
                        try:
                            s_acl.close()
                        except Exception:  # noqa: BLE001
                            pass
                shared_acls_to_rollback.clear()
                profile = _reset_profile_singleton(api, profile)
                retry_acl = _acl or _AclManager(api, profile.sid)
                shared_acls_to_rollback.append((retry_acl, _acl is None))
                eff_reads = [mirrored_map[_nt(d)][1] if _nt(d) in mirrored_map else d for d in reads]
                with _GRANT_LOCK:
                    for p in eff_reads + writes:
                        _GRANTED.pop(p, None)
                for d in eff_reads:
                    if hasattr(retry_acl, "persist"):
                        retry_acl.persist = True
                    retry_acl.ensure(d, "r")
                for d in writes:
                    is_temp_scratch = owned and d == scratch
                    if hasattr(retry_acl, "persist"):
                        retry_acl.persist = not is_temp_scratch
                    retry_acl.ensure(d, "w")
                res = _execute(api, req, profile)
            else:
                raise
        return res.stdout, res.stderr, res.exit_code
    except SandboxError as e:
        for s_acl, _ in reversed(shared_acls_to_rollback):
            if hasattr(s_acl, "rollback_newly_granted"):
                s_acl.rollback_newly_granted()
        return "", f"Sandbox unavailable: {e}", EXIT_SANDBOX
    except Exception as e:  # noqa: BLE001  (Never raise into callers / MCP servers)
        for s_acl, _ in reversed(shared_acls_to_rollback):
            if hasattr(s_acl, "rollback_newly_granted"):
                s_acl.rollback_newly_granted()
        return "", f"Sandbox unavailable: internal error {type(e).__name__}: {e}", EXIT_SANDBOX
    finally:
        for s_acl, owns_s in reversed(shared_acls_to_rollback):
            if owns_s:
                try:
                    s_acl.close()
                except Exception:  # noqa: BLE001
                    pass
        if held_venv_cfgs:
            _release_venv_cfg_mirrors(held_venv_cfgs, api=run_api)
        if ephemeral_acl is not None:
            for p in dict.fromkeys(ephemeral_granted):
                try:
                    ephemeral_acl.revoke(p)
                except Exception:  # noqa: BLE001
                    pass
            try:
                ephemeral_acl.close()
            except Exception:  # noqa: BLE001
                pass
        if ephemeral_profile is not None:
            if ephemeral_paths_recorded:
                _unrecord_session_profile(ephemeral_profile.name)
            _retire_ephemeral_profile(
                _api or _api_singleton(),
                ephemeral_profile,
                ephemeral_profile.name,
                async_retire=(_api is None and not profile_name),
            )
        elif ephemeral_name is not None:
            with _GRANT_LOCK:
                _OWN_EPHEMERAL_SESSIONS.pop(ephemeral_name, None)
            _unrecord_session_profile(ephemeral_name)
        if owned and scratch:
            with _GRANT_LOCK:
                _OWN_SCRATCH_DIRS.discard(scratch)
            _unrecord_grant(scratch, persist=False)
            _rmtree(scratch)
        if active_shared_lock is not None:
            active_shared_lock.release()
        with _RUNS_LOCK:
            _ACTIVE_RUNS = max(0, _ACTIVE_RUNS - 1)


_FROZEN_PYTHON_ERR = (
    "Frozen executable cannot run Python without an explicit python_exe; "
    "pass --python <path> or use run_sandboxed_process"
)


def _is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def _is_same_executable(path_a: str, path_b: str) -> bool:
    if not path_a or not path_b:
        return False
    a = os.path.abspath(_strip_win_prefix(path_a))
    b = os.path.abspath(_strip_win_prefix(path_b))
    if _nt(a) == _nt(b):
        return True
    try:
        return _nt(_resolve_target_path(a)) == _nt(_resolve_target_path(b))
    except OSError:
        return False


def run_python_windows(code: str, timeout: int = DEFAULT_TIMEOUT, cwd: str = None, memory_limit_mb: int = DEFAULT_MEMORY_MB, *,
                       python_exe: str = None, max_processes: int = DEFAULT_MAX_PROCESSES, read_dirs=(), write_dirs=(),
                       env: dict = None, path_map: dict = None, profile_name: str = None, isolate_session: bool = False,
                       _api=None, _profile=None, _acl=None) -> tuple:
    """Runs untrusted Python code via `python -s -B -X utf8 -` inside an AppContainer and Job Object
    (thin wrapper over `run_process_windows`; rejects Microsoft Store WindowsApps aliases and frozen self-execution).
    Returns (stdout, stderr, exit_code); never raises exceptions."""
    if _api is None and not _IS_WINDOWS:
        return "", "Sandbox unavailable: win_sandbox needs Windows (sys.platform == 'win32').", EXIT_UNSUPPORTED
    code_str = code if isinstance(code, str) else str(code)
    if _is_frozen():
        if not python_exe:
            return "", f"Sandbox unavailable: {_FROZEN_PYTHON_ERR}", EXIT_SANDBOX
        py = os.path.abspath(_strip_win_prefix(python_exe))
        if _is_same_executable(py, sys.executable):
            return "", f"Sandbox unavailable: {_FROZEN_PYTHON_ERR}", EXIT_SANDBOX
    else:
        py = os.path.abspath(_strip_win_prefix(python_exe or sys.executable))
    if not os.path.isfile(py):
        return "", f"Sandbox unavailable: python executable not found: {py}", EXIT_SANDBOX
    if "\\windowsapps\\" in py.lower():
        return "", "Sandbox unavailable: Microsoft Store Python (WindowsApps alias) cannot run inside an AppContainer; install python.org Python", EXIT_SANDBOX
    mapped_code = _apply_path_map(code_str, path_map)
    return run_process_windows(
        [py, "-s", "-B", "-X", "utf8", "-"],
        cwd=cwd,
        timeout=timeout,
        memory_limit_mb=memory_limit_mb,
        max_processes=max_processes,
        read_dirs=read_dirs,
        write_dirs=write_dirs,
        env=env,
        stdin_data=mapped_code.encode("utf-8"),
        profile_name=profile_name,
        isolate_session=isolate_session,
        _api=_api,
        _profile=_profile,
        _acl=_acl,
    )


def _find_python(core):
    for rel in (("Scripts", "python.exe"), ("bin", "python.exe"), ("bin", "python")):
        p = core.VENV.joinpath(*rel)
        if p.is_file():
            return str(p)
    return None


def run_python_core(core, code: str, timeout: int = 40, memory_limit_mb: int = 1024) -> str:
    """Drop-in replacement for core.run_python on Windows preserving the exact output string contract
    (stdout:/stderr:/exit code:/files created...) expected by orchestrator.parse_run.
    Reuses core._clip, core._snapshot, and core.TIMEOUT_MAX. Defaults to 1024 MB for scientific stacks."""
    py = _find_python(core)
    if not py:
        return "Python venv missing. Run setup.sh first."
    timeout = max(1, min(int(timeout), int(core.TIMEOUT_MAX)))
    helpers = getattr(core, "HELPERS_DIR", None)
    dirs = {"/agent/lib": core.LIB_DIR, "/agent/data": core.DATA_DIR, "/agent/fonts": core.FONTS_DIR, "/agent/shp": core.SHP_DIR,
            "/agent/helpers": helpers, "/agent/out": core.OUT_DIR}
    present = {k: str(v) for k, v in dirs.items() if v is not None and os.path.isdir(str(v))}
    read_dirs = [v for k, v in present.items() if k != "/agent/out"]
    env = {"PYTHONPATH": os.pathsep.join([present[k] for k in ("/agent/lib", "/agent/helpers") if k in present]),
           "MAP_DATA": present.get("/agent/data", ""), "MAP_FONTS": present.get("/agent/fonts", ""),
           "MAP_OUT": present.get("/agent/out", ""), "MAP_SHP": present.get("/agent/shp", ""),
           "MPLBACKEND": "Agg", "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1"}
    before = core._snapshot()
    out, err, rc = run_python_windows(code, timeout, None, memory_limit_mb, python_exe=py, read_dirs=read_dirs,
                                      write_dirs=[present["/agent/out"]] if "/agent/out" in present else [], env=env, path_map=present)
    if rc == EXIT_UNSUPPORTED or rc == EXIT_SANDBOX:
        return err if err.startswith("Sandbox unavailable") else f"Sandbox unavailable: {err}"
    if rc == EXIT_TIMEOUT:
        return f"Timed out after {timeout}s (job object terminated; all child processes killed)."
    parts = []
    if out:
        parts.append("stdout:\n" + core._clip(out))
    if err:
        parts.append("stderr:\n" + core._clip(err))
    parts.append(f"exit code: {rc}")
    after = core._snapshot()
    new = [f"{n} ({s // 1024} KB)" for n, (m, s) in after.items() if before.get(n) != (m, s)]
    if new:
        parts.append("files created/updated in out/: " + ", ".join(new))
    return "\n".join(parts)


def probe(timeout: int = 60, python_exe: str = None) -> tuple:
    """Quick health check verifying the sandbox launches and executes Python cleanly. Returns (ok, message)."""
    out, err, rc = run_python_windows("print('win_sandbox-ok')", timeout, python_exe=python_exe)
    if rc == 0 and "win_sandbox-ok" in out:
        return True, "ok"
    return False, (err or out or f"exit code {rc}").strip()[:400]


def cleanup_sandbox(extra_dirs=(), *, profile_name: str = PROFILE_NAME, _api=None, _pid_checker=None) -> list:
    """Revokes sandbox ACEs from all paths granted in this process or persisted in `.winsbx_granted_records` (plus extra_dirs),
    deletes the shared AppContainer profile, and recovers orphaned ephemeral session profiles (`<PROFILE_NAME>.s_<pid>_<hex>`)
    after verifying PID death (`ERROR_INVALID_PARAMETER = 87`) and revoking their recorded ACEs.
    Immediately refuses to run if executions are active in-process (_ACTIVE_RUNS > 0) or cross-process (ACTIVE_LOCK_FILE).
    Returns a list of problem strings (empty list = clean)."""
    problems = []
    with _RUNS_LOCK:
        if _ACTIVE_RUNS > 0:
            return ["cleanup_sandbox rejected: active executions in progress"]
    if _api is None and not _IS_WINDOWS:
        return problems
    api = _api or _api_singleton()
    cross_proc_lock = _InterProcessLock(ACTIVE_LOCK_FILE, exclusive=True, fail_immediately=True, api=api)
    if not cross_proc_lock.acquire() and cross_proc_lock.last_error == ERROR_LOCK_VIOLATION:
        return ["cleanup_sandbox rejected: active executions in progress in another process"]
    global _PROFILE
    pid_alive_fn = _pid_checker or _is_pid_alive
    try:
        if _api is None:
            _drain_ephemeral_pool(api, discard_ready=True)
        profile = _profile_singleton(api) if (profile_name == PROFILE_NAME and _api is None) else _AppContainerProfile(api, profile_name)
        acl = _AclManager(api, profile.sid)
        try:
            with _GRANT_LOCK, _InterProcessLock(RECORDS_LOCK_FILE, exclusive=True, api=api):
                persisted = _load_persisted_grants() if profile_name == PROFILE_NAME else []
                paths = list(dict.fromkeys(list(_GRANTED) + persisted + [_resolve_target_path(d) for d in extra_dirs]))
                if profile_name == PROFILE_NAME:
                    _GRANTED.clear()
                    _save_persisted_grants([])
            for p in paths:
                try:
                    acl.revoke(p)
                except SandboxError as e:
                    problems.append(str(e))
        finally:
            acl.close()
        if profile_name == PROFILE_NAME and _api is None:
            with _PROFILE_LOCK:
                profile.close()
                _PROFILE = None
        else:
            profile.close()
        hr = api.DeleteAppContainerProfile(profile_name)
        if hr != 0:
            problems.append(f"DeleteAppContainerProfile HRESULT 0x{hr & 0xFFFFFFFF:08X}")
        # Recover orphaned ephemeral sessions (<PROFILE_NAME>.s_<pid>_<hex>):
        # 1) Verify owner PID is dead (ERROR_INVALID_PARAMETER = 87).
        # 2) Derive dead session SID, revoke recorded ACEs from .winsbx_sessions_records, and delete its profile.
        if profile_name == PROFILE_NAME:
            with _RECORDS_IO_LOCK, _InterProcessLock(RECORDS_LOCK_FILE, exclusive=True, api=api):
                orphan_map = _discover_orphan_session_map()
                still_alive_map = {}
            for sname, spaths in orphan_map.items():
                if not sname.startswith(PROFILE_NAME + ".s_"):
                    continue
                owner_pid = _extract_session_pid(sname)
                if owner_pid is not None and pid_alive_fn(owner_pid):
                    still_alive_map[sname] = spaths
                    continue
                if spaths:
                    psid = c_void_p()
                    d_hr = api.DeriveAppContainerSidFromAppContainerName(sname, byref(psid))
                    if d_hr == 0 and psid.value:
                        try:
                            s_acl = _AclManager(api, psid.value, persist=False)
                            try:
                                for sp in spaths:
                                    try:
                                        s_acl.revoke(sp)
                                    except Exception:  # noqa: BLE001
                                        pass
                            finally:
                                s_acl.close()
                        finally:
                            api.FreeSid(psid.value)
                try:
                    api.DeleteAppContainerProfile(sname)
                except Exception:  # noqa: BLE001
                    pass
            with _RECORDS_IO_LOCK, _InterProcessLock(RECORDS_LOCK_FILE, exclusive=True, api=api):
                _save_persisted_session_map(still_alive_map)
                _RECORDED_EPHEMERAL_SESSIONS.clear()
                _RECORDED_EPHEMERAL_SESSIONS.update(still_alive_map.keys())
            problems.extend(_recover_venv_cfg_backups(api=api, pid_alive_fn=pid_alive_fn))
    except Exception as e:  # noqa: BLE001
        problems.append(f"{type(e).__name__}: {e}")
    finally:
        cross_proc_lock.release()
    return problems


def _atexit_cleanup(_api=None) -> None:
    """Process-scoped cleanup on interpreter exit:
    Never calls global cleanup_sandbox(), never deletes the shared default profile, and never revokes shared _GRANTED paths.
    Only restores held pyvenv.cfg mirrors and cleans ephemeral sessions (isolate_session=True) and scratch directories owned by the current process."""
    if _api is None and not _IS_WINDOWS:
        return
    with _VENV_CFG_LOCK:
        held_cfgs = list(_VENV_CFG_REFS.keys())
        for k in held_cfgs:
            _VENV_CFG_REFS[k][2] = 1
    if held_cfgs:
        _release_venv_cfg_mirrors(held_cfgs, api=_api)
    if _api is None:
        _drain_ephemeral_pool(None, discard_ready=True)
    with _GRANT_LOCK:
        own_sessions = list(_OWN_EPHEMERAL_SESSIONS.items())
        _OWN_EPHEMERAL_SESSIONS.clear()
        own_scratches = list(_OWN_SCRATCH_DIRS)
        _OWN_SCRATCH_DIRS.clear()
    for sname, (prof_obj, acl_obj, granted_paths) in own_sessions:
        if acl_obj is not None:
            for p in dict.fromkeys(granted_paths or ()):
                try:
                    acl_obj.revoke(p)
                except Exception:  # noqa: BLE001
                    pass
            try:
                acl_obj.close()
            except Exception:  # noqa: BLE001
                pass
        if prof_obj is not None:
            try:
                prof_obj.close()
            except Exception:  # noqa: BLE001
                pass
        try:
            (_api or _api_singleton()).DeleteAppContainerProfile(sname)
        except Exception:  # noqa: BLE001
            pass
        _unrecord_session_profile(sname)
    for sc in own_scratches:
        _unrecord_grant(sc, persist=False)
        _rmtree(sc)


if _IS_WINDOWS:
    atexit.register(_atexit_cleanup)


# ============================= Command-Line Interface (inspired by Linux bwrap) =============================
_CLI_USAGE = """Usage: wwrap [OPTIONS] -- <command> [args...]
       win-wrap [OPTIONS] -- <command> [args...]
       win-sandbox [OPTIONS] -- <command> [args...]
       python -m win_wrap [OPTIONS] -- <command> [args...]
       wwrap --mcp [--ro-bind <dir>] [--bind <dir>] [--python <path>] [--mem <MB>] [--timeout <sec>] [--max-procs <N>]
       wwrap --cleanup

Windows process sandbox modeled on Linux bubblewrap / bwrap (AppContainer + Job Objects + NTFS ACLs).

Options:
  --ro-bind <dir>     Grant read & execute access to <dir> (single path; repeatable)
  --bind <dir>        Grant read, write & delete access to <dir> (single path; repeatable)
  --cwd <dir>         Existing working directory inside the sandbox (default: temporary directory)
  --mem <MB>          Memory limit in MB for process and job (default: 512, range: 64..4096)
  --timeout <sec>     Wall-clock timeout in seconds (default: 30, range: 1..120)
  --max-procs <N>     Maximum active processes in the job (default: 2, range: 1..64)
  --env KEY=VALUE     Set environment variable inside the sandbox (repeatable)
  --python <path>     External python.exe for run_sandboxed_python in --mcp mode (required for frozen wwrap.exe)
  --isolate-session   Use a unique ephemeral AppContainer SID and delete it on exit
  --mcp               Run as an MCP server over stdio (JSON-RPC 2.0). In this mode --ro-bind / --bind define the only
                      directories an agent may request, and --mem / --timeout / --max-procs become upper limits.
  --cleanup           Revoke all granted ACLs, clean dead orphan sessions, and delete the sandbox profile
  -V, --version       Print the version and exit
  -h, --help          Show this help message and exit
"""


def _parse_cli_args(argv: list) -> dict:
    """Parses bwrap-inspired CLI arguments with zero third-party dependencies."""
    cfg = {
        "ro_binds": [],
        "binds": [],
        "cwd": None,
        "mem": DEFAULT_MEMORY_MB,
        "timeout": DEFAULT_TIMEOUT,
        "max_procs": DEFAULT_MAX_PROCESSES,
        "env": {},
        "python_exe": None,
        "isolate_session": False,
        "cleanup": False,
        "help": False,
        "version": False,
        "mcp": False,
        "given": set(),          # Names of limits passed explicitly: {"mem", "timeout", "max_procs"}
        "cmd": [],
    }
    i, n = 0, len(argv)
    while i < n:
        arg = argv[i]
        if arg == "--":
            cfg["cmd"] = list(argv[i + 1:])
            break
        if arg in ("-h", "--help"):
            cfg["help"] = True
            return cfg
        if arg in ("-V", "--version"):
            cfg["version"] = True
            return cfg
        if arg == "--cleanup":
            cfg["cleanup"] = True
            i += 1
            continue
        if arg == "--mcp":
            cfg["mcp"] = True
            i += 1
            continue
        if arg == "--isolate-session":
            cfg["isolate_session"] = True
            i += 1
            continue
        if arg in ("--ro-bind", "--bind", "--cwd", "--mem", "--timeout", "--max-procs", "--env", "--python"):
            if i + 1 >= n:
                raise ValueError(f"option {arg} requires an argument")
            val = argv[i + 1]
            i += 2
            if arg == "--ro-bind":
                cfg["ro_binds"].append(val)
            elif arg == "--bind":
                cfg["binds"].append(val)
            elif arg == "--cwd":
                cfg["cwd"] = val
            elif arg == "--mem":
                cfg["mem"] = int(val)
                cfg["given"].add("mem")
            elif arg == "--timeout":
                cfg["timeout"] = int(val)
                cfg["given"].add("timeout")
            elif arg == "--max-procs":
                cfg["max_procs"] = int(val)
                cfg["given"].add("max_procs")
            elif arg == "--env":
                if "=" not in val:
                    raise ValueError(f"--env requires KEY=VALUE format, got: {val!r}")
                k, _, v = val.partition("=")
                cfg["env"][k] = v
            elif arg == "--python":
                cfg["python_exe"] = val
            continue
        if not arg.startswith("-"):
            cfg["cmd"] = list(argv[i:])
            break
        raise ValueError(f"unknown option: {arg}")
    return cfg


def _validate_mcp_python(py_path: str) -> str:
    """Validates an explicit --python path for --mcp mode: existing regular file, non-reparse, non-Store, non-frozen self."""
    if not py_path or not isinstance(py_path, str):
        raise ValueError("--python requires a non-empty file path")
    cand = os.path.abspath(_strip_win_prefix(py_path))
    if not os.path.exists(cand) or not os.path.isfile(cand):
        raise ValueError(f"--python target does not exist or is not a file: {py_path}")
    if _is_link_or_junction(cand):
        raise ValueError(f"--python target must not be a symlink or junction: {py_path}")
    if "\\windowsapps\\" in cand.lower():
        raise ValueError(f"--python target cannot be a Microsoft Store WindowsApps alias: {py_path}")
    if _IS_WINDOWS and not _is_pe_file(cand):
        raise ValueError(f"--python target is not a valid Windows PE binary (missing MZ header): {py_path}")
    if _is_frozen() and _is_same_executable(cand, sys.executable):
        raise ValueError("--python cannot point to the frozen executable itself")
    return cand


# ============================= MCP Server (JSON-RPC 2.0 over stdio, standard library only) =============================
MCP_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")   # Newest first; used for version negotiation
MCP_SERVER_NAME = "win-wrap"
_MCP_MAX_TEXT_CHARS = 100000
_MCP_INSTRUCTIONS = (
    "Tools run code inside a Windows AppContainer and Job Object: no network access, no access to the user profile, "
    "and bounded memory, process count and wall-clock time. Directories can be exposed to a run only when the server "
    "operator allowed them; read_dirs, write_dirs and cwd outside the allowed directories are rejected."
)
_MCP_SHARED_MODE_WARNING = (
    "win-wrap warning: --mcp is running in shared session mode (without --isolate-session). "
    "Read-only NTFS ACEs granted to the shared AppContainer SID persist until `wwrap --cleanup` "
    "and remain visible to subsequent tool calls. Pass --isolate-session for strict per-call isolation "
    "(--isolate-session will become the default for --mcp in v0.2.0).\n"
)


def _mcp_tools(policy: dict = None) -> list:
    """Tool catalog returned by tools/list (names and argument names are part of the public interface)."""
    common = {
        "timeout": {"type": "integer", "minimum": 1, "maximum": HARD_MAX_TIMEOUT,
                    "description": "Wall-clock timeout in seconds (default 30). The operator may set a lower ceiling."},
        "memory_limit_mb": {"type": "integer", "minimum": MIN_MEMORY_MB, "maximum": HARD_MAX_MEMORY_MB,
                            "description": "Memory limit in MB per process and per job (default 512)."},
        "max_processes": {"type": "integer", "minimum": MIN_MAX_PROCESSES, "maximum": HARD_MAX_PROCESSES,
                          "description": "Maximum concurrent processes in the job (default 2)."},
        "read_dirs": {"type": "array", "items": {"type": "string"},
                      "description": "Directories exposed read-only. Must be inside a directory allowed by the server operator."},
        "write_dirs": {"type": "array", "items": {"type": "string"},
                       "description": "Directories exposed read-write. Must be inside a writable directory allowed by the server operator."},
        "cwd": {"type": "string",
                "description": "Working directory (writable). Must be inside a writable directory allowed by the operator; default is a private temporary directory."},
        "isolate_session": {"type": "boolean",
                            "description": "Use a unique one-shot AppContainer identity for this call (slower, strongest separation)."},
    }
    py_props = dict({"code": {"type": "string", "description": "Python source code to execute."}}, **common)
    proc_props = dict({
        "command": {
            "oneOf": [
                {"type": "array", "items": {"type": "string", "minLength": 1}, "minItems": 1},
                {"type": "string", "minLength": 1},
            ],
            "description": "Executable followed by its arguments as an array (e.g. [\"cmd.exe\", \"/c\", \"echo hi\"]) or a non-empty Windows command string.",
        }
    }, **common)
    tools = []
    if policy is None or policy.get("python_available", True):
        tools.append({
            "name": "run_sandboxed_python",
            "description": "Run Python code inside the Windows sandbox (no network, no user-profile access, bounded resources). "
                           "Returns JSON with exit_code, timed_out, sandbox_error, duration_ms, stdout and stderr.",
            "inputSchema": {"type": "object", "properties": py_props, "required": ["code"], "additionalProperties": False},
        })
    tools.extend([
        {"name": "run_sandboxed_process",
         "description": "Run any Windows executable or command inside the Windows sandbox (no network, no user-profile access, "
                        "bounded resources). Returns JSON with exit_code, timed_out, sandbox_error, duration_ms, stdout and stderr.",
         "inputSchema": {"type": "object", "properties": proc_props, "required": ["command"], "additionalProperties": False}},
        {"name": "get_sandbox_policy",
         "description": "Return the active operator sandbox policy as JSON (version, python_available, allowed read/write directories, default cwd, "
                        "isolate_session mode, defaults, and resource ceilings). Takes no arguments.",
         "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    ])
    return tools


def _mcp_policy(cfg: dict) -> dict:
    """Operator policy derived from CLI flags: allowed directories, defaults, and ceilings for agent-requested limits."""
    given = cfg.get("given") or set()
    py_exe = cfg.get("python_exe")
    if py_exe:
        py_exe = _validate_mcp_python(py_exe)
    python_available = bool(py_exe) if _is_frozen() else True
    return {
        "ro_roots": list(cfg.get("ro_binds") or []),
        "rw_roots": list(cfg.get("binds") or []),
        "cwd": cfg.get("cwd"),
        "env": dict(cfg.get("env") or {}),
        "python_exe": py_exe,
        "python_available": python_available,
        "isolate_session": bool(cfg.get("isolate_session")),
        "defaults": {"timeout": cfg["timeout"], "memory_limit_mb": cfg["mem"], "max_processes": cfg["max_procs"]},
        "ceilings": {"timeout": cfg["timeout"] if "timeout" in given else HARD_MAX_TIMEOUT,
                     "memory_limit_mb": cfg["mem"] if "mem" in given else HARD_MAX_MEMORY_MB,
                     "max_processes": cfg["max_procs"] if "max_procs" in given else HARD_MAX_PROCESSES},
    }


def _mcp_norm(path: str) -> str:
    _validate_raw_path(path)
    return _canonical(path)


def _mcp_within(path: str, roots) -> bool:
    """True when `path` equals or lies inside one of `roots` (DOS 8.3, symlinks/junctions, and '..' resolved before comparing)."""
    try:
        target = _mcp_norm(path)
    except SandboxError:
        return False
    for root in roots:
        try:
            base = _mcp_norm(root)
        except SandboxError:
            continue
        if _within_canon(target, base):
            return True
    return False


def _mcp_max_match_depth(path: str, roots) -> int:
    """Returns the longest matching canonical root prefix length containing `path`, or -1 if none match."""
    try:
        target = _mcp_norm(path)
    except SandboxError:
        return -1
    best = -1
    for root in roots:
        try:
            base = _mcp_norm(root)
        except SandboxError:
            continue
        if _within_canon(target, base) and len(base) > best:
            best = len(base)
    return best


def _mcp_dir_list(value, roots, label: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(x, str) and x for x in value):
        raise ValueError(f"{label} must be an array of non-empty strings")
    for p in value:
        try:
            _validate_raw_path(p)
        except SandboxError as e:
            raise ValueError(f"{label} entry rejected: {e}") from None
        if not roots:
            raise ValueError(f"{label} is not allowed: the server operator has not allowed any directory for this access (start the server with --ro-bind / --bind)")
        if not _mcp_within(p, roots):
            raise ValueError(f"{label} entry is outside the directories allowed by the server operator: {p}")
    return list(value)


def _mcp_allowed_exe_roots(policy: dict) -> tuple:
    """Returns (allowed_dirs_canon, exact_dirs_canon) defining where MCP run_sandboxed_process executables
    and their automatic _exe_roots()/pyvenv.cfg roots may reside."""
    sysroot = _pick(os.environ, "SystemRoot") or _pick(os.environ, "windir") or _win32_windows_dir()
    if not sysroot:
        raise ValueError("cannot determine SystemRoot to validate command executable (fail-closed)")
    allowed_dirs = [
        _canonical(ntpath.join(sysroot, "System32")),
        _canonical(ntpath.join(sysroot, "SysWOW64")),
    ]
    exact_dirs = {_canonical(sysroot)}
    for r in policy.get("ro_roots") or ():
        try:
            allowed_dirs.append(_mcp_norm(r))
        except SandboxError:
            continue
    trusted_py = policy.get("python_exe")
    if not trusted_py and policy.get("python_available", True) and not _is_frozen():
        trusted_py = sys.executable
    if trusted_py:
        try:
            py_abs = os.path.abspath(_strip_win_prefix(trusted_py))
            for r in _python_roots(py_abs):
                allowed_dirs.append(_canonical(r))
        except SandboxError:
            pass
    return tuple(dict.fromkeys(allowed_dirs)), frozenset(exact_dirs)


def _mcp_validate_command(command, policy: dict, write_dirs: list, cwd) -> tuple:
    """Strictly validates MCP run_sandboxed_process command[0] before any ACL grant:
    rejects non-PE files (missing 'MZ'), executables inside writable roots unless explicitly in ro_roots,
    executables outside trusted system/operator-read/trusted-Python roots, and forged pyvenv.cfg homes."""
    if isinstance(command, str) and command.strip():
        cmd = command
        argv = _split_cmdline_win(command)
    elif isinstance(command, list) and command and all(isinstance(x, str) and x for x in command):
        cmd = list(command)
        argv = list(command)
    else:
        raise ValueError("command must be a non-empty array of strings or a non-empty command string")
    if not argv or not argv[0]:
        raise ValueError("command executable is empty")
    raw_exe = argv[0]
    if ("\\" in raw_exe) or ("/" in raw_exe) or (":" in raw_exe):
        try:
            _validate_raw_path(raw_exe)
        except SandboxError as e:
            raise ValueError(f"command executable rejected: {e}") from None
    try:
        exe = _resolve_executable(raw_exe)
    except SandboxError as e:
        raise ValueError(f"command executable rejected: {e}") from None
    if "\\windowsapps\\" in exe.lower():
        raise ValueError("command executable cannot be a Microsoft Store WindowsApps alias")
    if _IS_WINDOWS and not _is_pe_file(exe):
        raise ValueError(f"command executable is not a valid Windows PE binary (missing MZ header): {raw_exe}")
    explicit_ro = list(policy.get("ro_roots") or [])
    writable = list(policy.get("rw_roots") or []) + list(write_dirs or []) + ([cwd] if cwd else [])
    if writable:
        max_writable_depth = _mcp_max_match_depth(exe, writable)
        max_ro_depth = _mcp_max_match_depth(exe, explicit_ro) if explicit_ro else -1
        if max_writable_depth >= 0 and max_writable_depth >= max_ro_depth:
            raise ValueError(f"command executable is inside a writable directory not explicitly allowed read-only by the operator: {raw_exe}")
    allowed_spec = _mcp_allowed_exe_roots(policy)
    if not _path_in_allowed_exe_roots(exe, allowed_spec):
        raise ValueError(f"command executable is outside trusted system directories and operator-allowed read roots: {raw_exe}")
    try:
        exe_roots = _exe_roots(exe)
    except SandboxError as e:
        raise ValueError(f"command executable roots rejected: {e}") from None
    for r in exe_roots:
        if not _path_in_allowed_exe_roots(r, allowed_spec):
            raise ValueError(f"command executable/pyvenv.cfg root is outside allowed operator roots: {r}")
        if writable:
            r_w_depth = _mcp_max_match_depth(r, writable)
            r_ro_depth = _mcp_max_match_depth(r, explicit_ro) if explicit_ro else -1
            if r_w_depth >= 0 and r_w_depth >= r_ro_depth:
                raise ValueError(f"command executable/pyvenv.cfg root is inside a writable directory not explicitly allowed read-only by the operator: {r}")
    return cmd, allowed_spec


def _mcp_run_tool(name: str, args, policy: dict, runners: dict, allowed_keys) -> tuple:
    """Validates agent arguments against the operator policy and runs the tool. Returns (exit_code, stdout, stderr).
    Raises ValueError with a readable message for invalid or disallowed arguments."""
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise ValueError("arguments must be an object")
    unknown = sorted(set(args) - set(allowed_keys))
    if unknown:
        raise ValueError("unknown argument(s): " + ", ".join(str(k) for k in unknown))
    limits = {}
    for key, lo, hard in (("timeout", 1, HARD_MAX_TIMEOUT), ("memory_limit_mb", MIN_MEMORY_MB, HARD_MAX_MEMORY_MB),
                          ("max_processes", MIN_MAX_PROCESSES, HARD_MAX_PROCESSES)):
        value = args.get(key)
        if value is None:
            value = policy["defaults"][key]
        elif isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{key} must be an integer")
        limits[key] = max(lo, min(policy["ceilings"][key], hard, value))
    read_dirs = _mcp_dir_list(args.get("read_dirs"), policy["ro_roots"] + policy["rw_roots"], "read_dirs")
    write_dirs = _mcp_dir_list(args.get("write_dirs"), policy["rw_roots"], "write_dirs")
    cwd = args.get("cwd")
    if cwd is None:
        cwd = policy["cwd"]
    else:
        if not isinstance(cwd, str) or not cwd:
            raise ValueError("cwd must be a non-empty string")
        try:
            _validate_raw_path(cwd)
        except SandboxError as e:
            raise ValueError(f"cwd rejected: {e}") from None
        if not policy["rw_roots"] or not _mcp_within(cwd, policy["rw_roots"]):
            raise ValueError("cwd is outside the writable directories allowed by the server operator")
    isolate = args.get("isolate_session", False)
    if not isinstance(isolate, bool):
        raise ValueError("isolate_session must be a boolean")
    common = dict(cwd=cwd, read_dirs=read_dirs, write_dirs=write_dirs, env=policy["env"] or None,
                  isolate_session=isolate or policy["isolate_session"], **limits)
    if name == "run_sandboxed_python":
        code = args.get("code")
        if not isinstance(code, str):
            raise ValueError("code must be a string")
        if policy.get("python_exe"):
            common["python_exe"] = policy["python_exe"]
        return runners["python"](code, **common)
    cmd, allowed_exe_roots = _mcp_validate_command(args.get("command"), policy, write_dirs, cwd)
    if runners["process"] is run_process_windows:
        common["_allowed_exe_roots"] = allowed_exe_roots
    return runners["process"](cmd, **common)


def _mcp_clip(text: str) -> str:
    if len(text) <= _MCP_MAX_TEXT_CHARS:
        return text
    return text[:_MCP_MAX_TEXT_CHARS] + f"\n...[truncated {len(text) - _MCP_MAX_TEXT_CHARS} characters]"


def _mcp_policy_snapshot(policy: dict) -> dict:
    """Returns a read-only JSON-serializable snapshot of the active operator policy (never exposing operator env values)."""
    return {
        "version": __version__,
        "python_available": bool(policy.get("python_available", not _is_frozen())),
        "ro_roots": list(policy["ro_roots"]),
        "rw_roots": list(policy["rw_roots"]),
        "cwd": policy["cwd"],
        "isolate_session": bool(policy["isolate_session"]),
        "defaults": dict(policy["defaults"]),
        "ceilings": dict(policy["ceilings"]),
    }


def _mcp_tool_result(rc, out, err, duration_ms: float = 0.0) -> dict:
    import json
    rc_int = int(rc)
    payload = {
        "exit_code": rc_int,
        "timed_out": rc_int == EXIT_TIMEOUT,
        "sandbox_error": rc_int in (EXIT_TIMEOUT, EXIT_SANDBOX, EXIT_UNSUPPORTED),
        "duration_ms": round(float(duration_ms), 2),
        "stdout": _mcp_clip(out or ""),
        "stderr": _mcp_clip(err or ""),
    }
    return {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}], "isError": rc_int != 0}


def _mcp_reply(mid, result) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _mcp_error(mid, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _mcp_batches_disallowed(session: dict) -> bool:
    """Returns True when the negotiated MCP protocol version removed JSON-RPC batching (2025-06-18+)."""
    ver = session.get("protocol_version") if session else None
    return isinstance(ver, str) and ver >= "2025-06-18"


def _mcp_handle(msg, policy: dict, runners: dict, session: dict = None):
    """Returns the response object for one JSON-RPC message, or None for notifications and client responses."""
    if not isinstance(msg, dict):
        return _mcp_error(None, -32600, "Invalid Request")
    mid = msg.get("id")
    if isinstance(mid, bool) or not (mid is None or isinstance(mid, (str, int))):
        mid = None
    method = msg.get("method")
    if method is None and ("result" in msg or "error" in msg):
        return None                      # A response to a server-initiated request; this server sends none.
    if msg.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return _mcp_error(mid, -32600, "Invalid Request")
    if "id" not in msg:
        return None                      # Notification (for example notifications/initialized): never answered.
    params = msg.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return _mcp_error(mid, -32602, "Invalid params")
    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in MCP_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSIONS[0]
        if session is not None:
            session["protocol_version"] = version
        return _mcp_reply(mid, {"protocolVersion": version, "capabilities": {"tools": {"listChanged": False}},
                                "serverInfo": {"name": MCP_SERVER_NAME, "version": __version__},
                                "instructions": _MCP_INSTRUCTIONS})
    if method == "ping":
        return _mcp_reply(mid, {})
    if method == "tools/list":
        return _mcp_reply(mid, {"tools": _mcp_tools(policy)})
    if method == "tools/call":
        known = {t["name"]: t for t in _mcp_tools(None)}
        name = params.get("name")
        if not isinstance(name, str) or name not in known:
            return _mcp_error(mid, -32602, f"Unknown tool: {name}")
        if name == "run_sandboxed_python" and not policy.get("python_available", True):
            return _mcp_reply(mid, _mcp_tool_result(EXIT_SANDBOX, "", f"Sandbox unavailable: {_FROZEN_PYTHON_ERR}", duration_ms=0.0))
        if name == "get_sandbox_policy":
            import json
            raw_args = params.get("arguments")
            if raw_args is None:
                raw_args = {}
            if not isinstance(raw_args, dict):
                return _mcp_reply(mid, {"content": [{"type": "text", "text": "Invalid arguments: arguments must be an object"}], "isError": True})
            if raw_args:
                unknown = ", ".join(sorted(str(k) for k in raw_args))
                return _mcp_reply(mid, {"content": [{"type": "text", "text": f"Invalid arguments: unknown argument(s): {unknown}"}], "isError": True})
            return _mcp_reply(mid, {"content": [{"type": "text", "text": json.dumps(_mcp_policy_snapshot(policy), ensure_ascii=False)}], "isError": False})
        import time
        t0 = time.perf_counter()
        try:
            out, err, rc = _mcp_run_tool(name, params.get("arguments"), policy, runners, known[name]["inputSchema"]["properties"])
        except ValueError as e:
            return _mcp_reply(mid, {"content": [{"type": "text", "text": f"Invalid arguments: {e}"}], "isError": True})
        except Exception as e:  # noqa: BLE001
            return _mcp_reply(mid, {"content": [{"type": "text", "text": f"Sandbox unavailable: internal error {type(e).__name__}: {e}"}], "isError": True})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return _mcp_reply(mid, _mcp_tool_result(rc, out, err, duration_ms=elapsed_ms))
    return _mcp_error(mid, -32601, f"Method not found: {method}")


def _mcp_serve(cfg: dict = None, stdin=None, stdout=None, stderr=None, *, _run_python=None, _run_process=None) -> int:
    """Runs the MCP server: newline-delimited JSON-RPC 2.0 messages on stdin, responses on stdout (nothing else is ever
    written to stdout). `stdin` / `stdout` are binary streams (default: the process standard streams)."""
    import json
    cfg = cfg if cfg is not None else _parse_cli_args(["--mcp"])
    policy = _mcp_policy(cfg)
    runners = {"python": _run_python or run_python_windows, "process": _run_process or run_process_windows}
    inp = stdin if stdin is not None else sys.stdin.buffer
    out = stdout if stdout is not None else sys.stdout.buffer
    err_stream = stderr if stderr is not None else sys.stderr
    session = {"protocol_version": None}

    if not policy["isolate_session"] and err_stream is not None:
        try:
            try:
                err_stream.write(_MCP_SHARED_MODE_WARNING)
            except TypeError:
                err_stream.write(_MCP_SHARED_MODE_WARNING.encode("utf-8"))
            err_stream.flush()
        except OSError:
            pass

    def send(obj) -> None:
        out.write((json.dumps(obj, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii"))
        out.flush()

    try:
        while True:
            raw = inp.readline()
            if not raw:
                return 0
            line = raw.decode("utf-8", errors="replace").strip() if isinstance(raw, bytes) else str(raw).strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                send(_mcp_error(None, -32700, "Parse error"))
                continue
            if isinstance(msg, list):
                if _mcp_batches_disallowed(session):
                    send(_mcp_error(None, -32600, f"Invalid Request: JSON-RPC batching is not supported in MCP protocol version {session['protocol_version']}"))
                    continue
                if not msg:
                    send(_mcp_error(None, -32600, "Invalid Request"))
                    continue
                replies = [r for r in (_mcp_handle(m, policy, runners, session) for m in msg) if r is not None]
                if replies:
                    send(replies)
                continue
            reply = _mcp_handle(msg, policy, runners, session)
            if reply is not None:
                send(reply)
    except OSError:
        return 0                         # The client closed the pipe.


def _stream_is_tty(stream) -> bool:
    if stream is None:
        return True
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return True


def _ensure_cli_utf8_streams() -> None:
    """Reconfigures piped/redirected stdout & stderr to UTF-8 when PYTHONIOENCODING is not explicitly set."""
    if os.environ.get("PYTHONIOENCODING"):
        return
    for stream in (sys.stdout, sys.stderr):
        if stream is None or _stream_is_tty(stream):
            continue
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except (AttributeError, ValueError, OSError):
                pass


def _read_cli_stdin() -> bytes:
    """Reads piped or redirected stdin up to MAX_CAPTURE_BYTES without hanging on TTYs, DEVNULL, or idle open pipes."""
    in_stream = sys.stdin
    if in_stream is None or _stream_is_tty(in_stream):
        return None
    buf = getattr(in_stream, "buffer", None)
    if buf is None:
        return None
    if _IS_WINDOWS and _MSVCRT is not None:
        try:
            fd = in_stream.fileno()
        except (AttributeError, ValueError, OSError):
            fd = -1
        if fd >= 0:
            try:
                h = _MSVCRT.get_osfhandle(fd)
                api = _api_singleton()
                ftype = api.GetFileType(h)
                if ftype == FILE_TYPE_PIPE:
                    avail = c_uint32(0)
                    ok = api.PeekNamedPipe(h, None, 0, None, byref(avail), None)
                    if not ok or avail.value == 0:
                        return None
                elif ftype != FILE_TYPE_DISK:
                    return None
            except Exception:  # noqa: BLE001
                return None
    try:
        data = buf.read(MAX_CAPTURE_BYTES)
        return data if data else None
    except (OSError, ValueError):
        return None


def _safe_cli_write(stream, text: str) -> None:
    """Writes text to stdout/stderr without crashing or silently mangling UTF-8 on legacy Windows codepages."""
    try:
        stream.write(text)
    except UnicodeEncodeError:
        if not os.environ.get("PYTHONIOENCODING") and not _stream_is_tty(stream):
            buf = getattr(stream, "buffer", None)
            if buf is not None:
                try:
                    stream.flush()
                except (AttributeError, OSError, ValueError):
                    pass
                buf.write(text.encode("utf-8", errors="replace"))
                return
        enc = getattr(stream, "encoding", None) or "utf-8"
        stream.write(text.encode(enc, errors="replace").decode(enc, errors="replace"))


def cli_main(argv: list = None, *, _runner=None) -> int:
    """CLI entry point: executes the isolated command, writes stdout/stderr, and returns its exit code.
    With --mcp it serves the Model Context Protocol over stdio instead."""
    argv = sys.argv[1:] if argv is None else list(argv)
    try:
        cfg = _parse_cli_args(argv)
    except ValueError as e:
        _ensure_cli_utf8_streams()
        _safe_cli_write(sys.stderr, f"win-wrap CLI error: {e}\n{_CLI_USAGE}")
        return 2
    if cfg["help"]:
        _ensure_cli_utf8_streams()
        _safe_cli_write(sys.stdout, _CLI_USAGE)
        return 0
    if cfg["version"]:
        _ensure_cli_utf8_streams()
        _safe_cli_write(sys.stdout, f"win-wrap {__version__}\n")
        return 0
    if cfg["cleanup"]:
        _ensure_cli_utf8_streams()
        problems = cleanup_sandbox()
        if problems:
            _safe_cli_write(sys.stderr, "cleanup problems:\n" + "\n".join(problems) + "\n")
            return 1
        _safe_cli_write(sys.stdout, "win-wrap cleanup: ok\n")
        return 0
    if cfg["mcp"]:
        if cfg["cmd"]:
            _ensure_cli_utf8_streams()
            _safe_cli_write(sys.stderr, "win-wrap CLI error: --mcp cannot be combined with a command\n" + _CLI_USAGE)
            return 2
        if cfg["python_exe"]:
            try:
                cfg["python_exe"] = _validate_mcp_python(cfg["python_exe"])
            except ValueError as e:
                _ensure_cli_utf8_streams()
                _safe_cli_write(sys.stderr, f"win-wrap CLI error: {e}\n")
                return 2
        return _mcp_serve(cfg)
    _ensure_cli_utf8_streams()
    if cfg["python_exe"]:
        _safe_cli_write(sys.stderr, "win-wrap CLI error: --python is only valid with --mcp\n" + _CLI_USAGE)
        return 2
    if not cfg["cmd"]:
        _safe_cli_write(sys.stderr, "win-wrap CLI error: missing command after '--'\n" + _CLI_USAGE)
        return 2
    stdin_data = _read_cli_stdin()
    runner = _runner or run_process_windows
    prev_one_shot = getattr(_POOL_ONE_SHOT, "active", False)
    _POOL_ONE_SHOT.active = True
    try:
        run_kw = dict(
            cwd=cfg["cwd"],
            timeout=cfg["timeout"],
            memory_limit_mb=cfg["mem"],
            max_processes=cfg["max_procs"],
            read_dirs=cfg["ro_binds"],
            write_dirs=cfg["binds"],
            env=cfg["env"],
            isolate_session=cfg["isolate_session"],
        )
        if stdin_data is not None:
            run_kw["stdin_data"] = stdin_data
        out, err, rc = runner(cfg["cmd"], **run_kw)
    finally:
        _POOL_ONE_SHOT.active = prev_one_shot
    if out:
        _safe_cli_write(sys.stdout, out)
    if err:
        _safe_cli_write(sys.stderr, err if err.endswith("\n") else err + "\n")
    return int(rc)


if __name__ == "__main__":
    sys.exit(cli_main())
