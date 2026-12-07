r"""Standalone self-test suite for win_sandbox (lib/win_sandbox.py).

Targets Windows 10/11 (x64). On non-Windows hosts (Linux/macOS), exits cleanly with SKIP (0).

Part A (Windows verification — SDK ABI, AST/helper checks & mocked kernel behavior):
  A-1..A-15 verify Win32 x64 struct sizes/offsets against the Windows SDK, flag constants,
  complete _SIGNATURES coverage (39 bound Win32 calls), zero third-party imports,
  path validation rules, mocked execution ordering (Job -> suspended CreateProcessW ->
  AssignProcessToJobObject -> ResumeThread -> WaitForSingleObject -> TerminateJobObject),
  fail-closed error hygiene (no handle leaks), bwrap-style CLI parsing, DENY ACE /
  INHERIT_ONLY_ACE handling, inter-process locking, DOS 8.3 & symlink/junction rejection,
  crashed ephemeral session recovery, STATE_DIR\py_mirror & venv pyvenv.cfg mirroring,
  the built-in stdio JSON-RPC 2.0 MCP server (--mcp), and release/packaging parity.

Part B & B-MCP (Windows only; live OS confinement proof):
  Four live confinement scenarios (network, memory, timeout/fork-bomb, filesystem),
  each with a positive witness (proving target code actually executed inside the sandbox)
  and a control witness outside the sandbox, startup & isolated-session latency benchmarks,
  live virtual environment (venv) tests, and live stdio MCP server confinement tests.

Usage: python -B tests/test_win_sandbox.py  (exits 1 on any FAIL; 0 on PASS/SKIP).
Output format: PASS/FAIL/SKIP lines followed by 'Result: PASS=... FAIL=... SKIP=...'.
"""
import ast
import contextlib
import ctypes
import importlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lib"))
import win_sandbox as W  # noqa: E402

IS_WIN = sys.platform == "win32"
_res = {"PASS": 0, "FAIL": 0, "SKIP": 0}


def check(label, cond, detail=""):
    ok = bool(cond)
    _res["PASS" if ok else "FAIL"] += 1
    print(f"  {'PASS' if ok else 'FAIL'}  {label}" + ("" if ok else f"   <- {str(detail)[:400]}"), flush=True)
    return ok


def skip(label, why):
    _res["SKIP"] += 1
    print(f"  SKIP  {label}  ({why})", flush=True)


def section(title):
    print(f"\n== {title} ==", flush=True)


# ========================== Mock Win32 API ==========================
class FakeProfile:
    sid = 0xABCD0000

    def sid_string(self):
        return "S-1-15-2-FAKE"


class FakeAcl:
    """Records requested ACL grants without modifying real NTFS permissions."""

    def __init__(self):
        self.calls = []

    def ensure(self, path, mode):
        self.calls.append((mode, path))

    def close(self):
        pass


class FakeApi:
    """Simulates Win32 calls by name, recording events and raw kernel-bound parameters.
    fail: call keys that return failure (e.g. 'CreateProcessW' or 'SetInformationJobObject:9').
    raise_in: call key that raises a Python RuntimeError.
    """

    def __init__(self, stdout=b"", stderr=b"", exit_code=0, hang=False, fail=(), cpu_100ns=0, raise_in=None, stdout_chunks=None):
        self.events, self.lock, self._h = [], threading.Lock(), 0x1000
        self.open, self.double_close = set(), []
        self.fail, self.raise_in = set(fail), raise_in
        self.exit_code, self.hang, self.cpu = exit_code, hang, cpu_100ns
        self.limits, self.attrs, self.create, self.written = {}, [], None, b""
        self.pipes, self.read_data, self.terminated = [], {}, threading.Event()
        self.err = 0
        self._stdout = stdout_chunks if stdout_chunks is not None else ([stdout] if stdout else [])
        self._stderr = [stderr] if stderr else []
        self.job = self.proc = self.thread = 0
        self.term_calls = []
        self.mutexes = set()
        self.mutex_names = []
        self.mutex_released = []
        self.mutex_wait_rc = 0

    def _new(self):
        with self.lock:
            self._h += 8
            self.open.add(self._h)
            return self._h

    def _ev(self, *e):
        with self.lock:
            self.events.append(e if len(e) > 1 else e[0])

    def _check(self, name):
        if self.raise_in == name:
            raise RuntimeError(f"boom in {name}")
        if name in self.fail:
            self.err = 5
            return False
        return True

    def last_error(self):
        return self.err

    @staticmethod
    def error_text(code):
        return f"fake error {code}"

    # kernel32
    def CreateJobObjectW(self, sa, name):
        self._ev("CreateJobObjectW")
        if not self._check("CreateJobObjectW"):
            return 0
        self.job = self._new()
        return self.job

    def SetInformationJobObject(self, h, cls, ref, size):
        self._ev("SetInformationJobObject", cls)
        if not self._check(f"SetInformationJobObject:{cls}"):
            return 0
        self.limits[cls] = ctypes.string_at(ctypes.addressof(ref._obj), size)
        return 1

    def QueryInformationJobObject(self, h, cls, ref, size, ret):
        ref._obj.TotalUserTime = self.cpu
        return 1

    def CreatePipe(self, pr, pw, sa, size):
        self._ev("CreatePipe")
        if not self._check("CreatePipe" if len(self.pipes) < 1 else f"CreatePipe{len(self.pipes) + 1}"):
            return 0
        r, w = self._new(), self._new()
        pr._obj.value, pw._obj.value = r, w
        self.pipes.append((r, w))
        idx = len(self.pipes)
        if idx == 2:
            self.read_data[r] = list(self._stdout)
        elif idx == 3:
            self.read_data[r] = list(self._stderr)
        return 1

    def SetHandleInformation(self, h, mask, flags):
        return 1

    def InitializeProcThreadAttributeList(self, lst, count, flags, size_ref):
        self._ev("InitAttrList", lst is None)
        if lst is None:
            size_ref._obj.value = 48
            self.err = 122
            return 0
        return 1

    def UpdateProcThreadAttribute(self, lst, flags, attr, value, size, prev, ret):
        self._ev("UpdateAttr", attr)
        obj = getattr(value, "_obj", value)
        self.attrs.append((attr, bytes(obj)))
        return 1

    def DeleteProcThreadAttributeList(self, lst):
        self._ev("DeleteAttrList")

    def CreateProcessW(self, app, cmd, psa, tsa, inherit, flags, env, cwd, si_ref, pi_ref):
        self._ev("CreateProcessW")
        if self.raise_in == "CreateProcessW":
            raise RuntimeError("boom in CreateProcessW")
        if not self._check("CreateProcessW"):
            return 0
        self.create = {"app": app, "cmdline": bytes(cmd).decode("utf-16-le").rstrip("\x00"), "inherit": inherit, "flags": flags,
                       "env": bytes(env).decode("utf-16-le"), "cwd": cwd, "si": W.STARTUPINFOEXW.from_buffer_copy(si_ref._obj)}
        pi = pi_ref._obj
        pi.hProcess, pi.hThread, pi.dwProcessId, pi.dwThreadId = self._new(), self._new(), 4242, 4243
        self.proc, self.thread = pi.hProcess, pi.hThread
        return 1

    def AssignProcessToJobObject(self, job, proc):
        self._ev("AssignProcessToJobObject")
        return 1 if self._check("AssignProcessToJobObject") else 0

    def ResumeThread(self, h):
        self._ev("ResumeThread")
        return 1

    def WaitForSingleObject(self, h, ms):
        if h in self.mutexes:
            return self.mutex_wait_rc
        self._ev("Wait", ms)
        if self.raise_in == "WaitForSingleObject":
            raise RuntimeError("boom in WaitForSingleObject")
        return 0x102 if self.hang else 0

    def GetExitCodeProcess(self, h, ref):
        ref._obj.value = 259 if self.hang else self.exit_code
        return 1

    def TerminateJobObject(self, h, code):
        self._ev("TerminateJobObject", code)
        with self.lock:
            self.term_calls.append(code)
        self.terminated.set()
        return 1

    def TerminateProcess(self, h, code):
        self._ev("TerminateProcess", code)
        return 1

    def CloseHandle(self, h):
        with self.lock:
            if h not in self.open:
                self.double_close.append(h)
            self.open.discard(h)
            self.events.append(("CloseHandle", h))
        return 1

    def CancelIoEx(self, h, ov):
        self._ev("CancelIoEx", h)
        self.terminated.set()
        return 1

    def LockFileEx(self, h, flags, res, nlow, nhigh, ov):
        if "LockFileEx" in self.fail:
            self.err = W.ERROR_LOCK_VIOLATION
            return 0
        return 1

    def UnlockFileEx(self, h, res, nlow, nhigh, ov):
        return 1

    def CreateMutexW(self, sa, initial, name):
        self.mutex_names.append(name)
        if not self._check("CreateMutexW"):
            return 0
        h = self._new()
        self.mutexes.add(h)
        return h

    def ReleaseMutex(self, h):
        self.mutex_released.append(h)
        return 1

    def GetFileType(self, h):
        return 2

    def PeekNamedPipe(self, h, buf, size, read_ref, avail_ref, left_ref):
        if avail_ref is not None:
            avail_ref._obj.value = 0
        return 1

    def ReadFile(self, h, buf, n, nref, ov):
        q = self.read_data.get(h)
        if q:
            data = q.pop(0)[:n]
            ctypes.memmove(buf, data, len(data))
            nref._obj.value = len(data)
            return 1
        if self.hang:
            self.terminated.wait(5.0)
        self.err = 109
        return 0

    def WriteFile(self, h, data, n, nref, ov):
        with self.lock:
            self.written += bytes(data)[:n]
        nref._obj.value = n
        return 1

    def index(self, *event):
        """Returns the event index or a huge sentinel if absent so ordering checks fail cleanly."""
        try:
            return self.events.index(event if len(event) > 1 else event[0])
        except ValueError:
            return 10 ** 9


def run_fake(code="print('hi')", timeout=30, memory=512, api=None, acl=None, tmp=None, **kw):
    api = api or FakeApi(stdout=b"hello\r\n")
    acl = acl or FakeAcl()
    tmp = tmp or tempfile.mkdtemp(prefix="winsbx_fake_")
    out = W.run_python_windows(code, timeout, tmp, memory, python_exe=sys.executable, _api=api, _profile=FakeProfile(), _acl=acl, **kw)
    return out, api, acl, tmp


# ========================== Part A: Cross-Platform Engine & SDK Verification ==========================
def part_a():
    section("A-1) Win32 Structs: Sizes and Offsets vs. Windows SDK (x64)")
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        skip("Struct sizes", "Reference layout is x64 (8-byte pointers)")
    else:
        bad = {n: (ctypes.sizeof(getattr(W, n)), exp) for n, exp in W.SDK_X64_SIZES.items() if ctypes.sizeof(getattr(W, n)) != exp}
        check(f"All {len(W.SDK_X64_SIZES)} struct sizes match Windows SDK x64 (JOBOBJECT_EXTENDED_LIMIT_INFORMATION=144, STARTUPINFOEXW=112, ...)", not bad, bad)
        off = lambda cls, f: getattr(cls, f).offset
        E, B, S = W.JOBOBJECT_EXTENDED_LIMIT_INFORMATION, W.JOBOBJECT_BASIC_LIMIT_INFORMATION, W.STARTUPINFOW
        check("Job limit offsets: LimitFlags=16, ActiveProcessLimit=40, PriorityClass=56, ProcessMemoryLimit=112, JobMemoryLimit=120",
              (off(B, "LimitFlags"), off(B, "ActiveProcessLimit"), off(B, "PriorityClass"), off(E, "ProcessMemoryLimit"), off(E, "JobMemoryLimit")) == (16, 40, 56, 112, 120),
              (off(B, "LimitFlags"), off(B, "ActiveProcessLimit"), off(E, "ProcessMemoryLimit")))
        check("STARTUPINFOW offsets: dwFlags=60, hStdInput=80, hStdOutput=88, hStdError=96",
              (off(S, "dwFlags"), off(S, "hStdInput"), off(S, "hStdOutput"), off(S, "hStdError")) == (60, 80, 88, 96))
        check("Other offsets: PROCESS_INFORMATION.dwProcessId=16, SECURITY_CAPABILITIES.CapabilityCount=16, STARTUPINFOEXW.lpAttributeList=104",
              (off(W.PROCESS_INFORMATION, "dwProcessId"), off(W.SECURITY_CAPABILITIES, "CapabilityCount"), off(W.STARTUPINFOEXW, "lpAttributeList")) == (16, 16, 104))

    section("A-2) Constants (Windows SDK Values)")
    exp = {"JOB_OBJECT_LIMIT_JOB_TIME": 0x4, "JOB_OBJECT_LIMIT_ACTIVE_PROCESS": 0x8, "JOB_OBJECT_LIMIT_PROCESS_MEMORY": 0x100,
           "JOB_OBJECT_LIMIT_JOB_MEMORY": 0x200, "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE": 0x2000, "JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION": 0x400,
           "JobObjectExtendedLimitInformation": 9, "JobObjectBasicUIRestrictions": 4, "JobObjectBasicAccountingInformation": 1,
           "CREATE_SUSPENDED": 0x4, "CREATE_UNICODE_ENVIRONMENT": 0x400, "EXTENDED_STARTUPINFO_PRESENT": 0x80000, "CREATE_NO_WINDOW": 0x08000000,
           "PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES": 0x20009, "PROC_THREAD_ATTRIBUTE_HANDLE_LIST": 0x20002, "STARTF_USESTDHANDLES": 0x100,
           "READ_MASK": 0x1200A9, "DACL_SECURITY_INFORMATION": 4, "SE_FILE_OBJECT": 1, "HRESULT_ALREADY_EXISTS": 0x800700B7, "STILL_ACTIVE": 259}
    bad = {k: (hex(getattr(W, k)), hex(v)) for k, v in exp.items() if getattr(W, k) != v}
    check("Flag and info-class constants match documented Windows SDK values", not bad, bad)
    ui = (W.JOB_OBJECT_UILIMIT_HANDLES | W.JOB_OBJECT_UILIMIT_READCLIPBOARD | W.JOB_OBJECT_UILIMIT_WRITECLIPBOARD | W.JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
          | W.JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | W.JOB_OBJECT_UILIMIT_GLOBALATOMS | W.JOB_OBJECT_UILIMIT_DESKTOP | W.JOB_OBJECT_UILIMIT_EXITWINDOWS)
    check("UI restrictions cover all 8 JOB_OBJECT_UILIMIT_* flags (0xFF)", ui == W.UI_RESTRICT_ALL == 0xFF)

    section("A-3) Function Table: Explicit argtypes/restype on Every Win32 Call")
    src = (HERE.parent / "lib" / "win_sandbox.py").read_text(encoding="utf-8")
    used = set(re.findall(r"\bapi\.([A-Z][A-Za-z]+)\(", src)) | set(re.findall(r"self\.api\.([A-Z][A-Za-z]+)\(", src))
    missing = sorted(used - set(W._SIGNATURES))
    check(f"All called Win32 functions ({len(used)}) are declared in _SIGNATURES (total {len(W._SIGNATURES)} bound)", not missing and len(W._SIGNATURES) == 39, (missing, len(W._SIGNATURES)))
    arity = {"CreateProcessW": 10, "ReadFile": 5, "WriteFile": 5, "UpdateProcThreadAttribute": 7, "SetNamedSecurityInfoW": 7, "GetNamedSecurityInfoW": 8,
             "SetInformationJobObject": 4, "CreateAppContainerProfile": 6, "InitializeProcThreadAttributeList": 4, "CreatePipe": 4,
             "LockFileEx": 6, "UnlockFileEx": 5, "CreateMutexW": 3, "ReleaseMutex": 1, "GetFileType": 1, "PeekNamedPipe": 6, "GetWindowsDirectoryW": 2}
    check("Critical Win32 function arities match documented signatures", all(len(W._SIGNATURES[n][2]) == k for n, k in arity.items()),
          {n: (len(W._SIGNATURES[n][2]), k) for n, k in arity.items() if len(W._SIGNATURES[n][2]) != k})
    check("Handles and pointers use 64-bit c_void_p (never 32-bit int)", all(W._SIGNATURES[n][1] is W.c_void_p for n in ("CreateJobObjectW", "LocalFree", "FreeSid"))
          and W._SIGNATURES["CreateProcessW"][2][1] is W.c_void_p)

    section("A-4) Zero External Dependencies, No print(), No Shell")
    tree = ast.parse(src)
    mods = {n.names[0].name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)}
    mods |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    allowed = {"__future__", "atexit", "ctypes", "json", "msvcrt", "ntpath", "os", "re", "shutil", "subprocess", "sys", "tempfile", "threading", "time"}
    full = {(n.module or "") for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    check("Imports use stdlib only (no pywin32, no ctypes.wintypes)", mods <= allowed and not any("wintypes" in m or "win32" in m for m in full), mods - allowed)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    bad_print = [c.lineno for c in calls if isinstance(c.func, ast.Name) and c.func.id == "print"]
    bad_proc = [c.lineno for c in calls if isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name)
                and ((c.func.value.id == "subprocess" and c.func.attr in ("Popen", "run", "call", "check_output", "check_call", "getoutput"))
                     or (c.func.value.id == "os" and c.func.attr in ("system", "popen", "startfile", "spawnv", "execv")))]
    bad_shell = [c.lineno for c in calls for k in c.keywords if k.arg == "shell"]
    check("AST check: no print(), no shell=, no os.system, no subprocess spawning (list2cmdline only)", not (bad_print or bad_proc or bad_shell),
          (bad_print, bad_proc, bad_shell))
    check("Importing win_sandbox does not load pywin32 modules", not any(m in sys.modules for m in ("win32api", "pywintypes", "win32con")))

    section("A-5) Pure Helpers: Environment, Command Line, Paths, Limits")
    blk = bytes(W._env_block({"b_var": "2", "A_var": "1", "bad=name": "x", "": "x", "C": "va\x00lue"})).decode("utf-16-le")
    check("Environment block: case-insensitive sort, double-NUL terminated, drops invalid names, strips NULs", blk == "A_var=1\x00b_var=2\x00C=value\x00\x00", repr(blk))
    check("Empty environment block equals double-NUL", bytes(W._env_block({})).decode("utf-16-le") == "\x00\x00")
    cmd_cases = [
        [r"C:\Program Files\Python311\python.exe", "-s", "-"],
        ["tool.exe", "", "a\tb", 'he said "hi"', r"C:\dir with space\\", r'foo\"bar'],
    ]
    check("Command line quotes paths with spaces per Windows rules",
          W._cmdline(cmd_cases[0]) == '"C:\\Program Files\\Python311\\python.exe" -s -'
          and all(W._cmdline(c) == subprocess.list2cmdline(c) for c in cmd_cases),
          [(W._cmdline(c), subprocess.list2cmdline(c)) for c in cmd_cases])
    check("_wbuf produces NUL-terminated UTF-16LE including non-BMP characters", bytes(W._wbuf("a😀")) == "a😀".encode("utf-16-le") + b"\x00\x00")
    check("path_map replaces longest prefix first using forward slashes",
          W._apply_path_map("open('/agent/out/x.png'); '/agent/lib'", {"/agent/out": r"C:\p\out", "/agent": r"C:\p"}) == "open('C:/p/out/x.png'); 'C:/p/lib'")
    check("Resource limits clamp properly: memory 64..4096 (default 512), timeout 1..120 (default 30)",
          [W.describe_limits(m)["memory_bytes"] // 2**20 for m in (1, 512, 10**6, "x", None)] == [64, 512, 4096, 512, 512]
          and [W.describe_limits(512, t)["wall_timeout_s"] for t in (0, 30, 10**6, "x")] == [1, 30, 120, 30])
    env = {"USERPROFILE": r"C:\Users\alice", "SystemRoot": r"C:\Windows", "ProgramFiles": r"C:\Program Files", "ProgramData": r"C:\ProgramData"}

    def refused(fn, p):
        try:
            fn(p, env)
            return False
        except W.SandboxError:
            return True
    bad_w = [r"C:\\", "C:\\", r"C:\Users", r"C:\Users\alice", r"c:\users\ALICE", r"C:\Users\alice\proj\..\..", r"C:\Windows\Temp", r"C:\Program Files\x",
             r"C:\ProgramData\x", r"\\srv\share\x"]
    check("Write guard rejects drive roots, Users, USERPROFILE, system dirs, and UNC paths (including case/.. variants)", all(refused(W.check_write_root, p) for p in bad_w),
          [p for p in bad_w if not refused(W.check_write_root, p)])
    good_w = [r"C:\Users\alice\proj\out", r"D:\scratch", r"C:\work\scratch"]
    check("Write guard allows project subdirectories and scratch dirs", not any(refused(W.check_write_root, p) for p in good_w), [p for p in good_w if refused(W.check_write_root, p)])
    bad_r = ["C:\\", r"C:\Users", r"C:\Users\alice", r"\\srv\share"]
    check("Read guard rejects drive roots, Users, USERPROFILE root, and UNC paths", all(refused(W.check_read_root, p) for p in bad_r))
    check("Read guard allows Python install and project lib/ dirs under user directory", not any(refused(W.check_read_root, p) for p in (r"C:\Users\alice\proj\lib", r"C:\Program Files\Python311", r"C:\Users\alice\AppData\Local\Programs\Python\Python311")))

    env_no_prof = {"SystemRoot": r"C:\Windows", "ProgramFiles": r"C:\Program Files"}
    try:
        W.check_write_root(r"C:\work\scratch", env_no_prof)
        no_prof_w_err = ""
    except W.SandboxError as e:
        no_prof_w_err = str(e)
    try:
        W.check_read_root(r"C:\work\lib", env_no_prof)
        no_prof_r_err = ""
    except W.SandboxError as e:
        no_prof_r_err = str(e)
    check("Fail-closed protected roots: missing USERPROFILE rejects check_write_root and check_read_root with SandboxError",
          "USERPROFILE" in no_prof_w_err and "USERPROFILE" in no_prof_r_err, (no_prof_w_err, no_prof_r_err))

    env_no_sys = {"USERPROFILE": r"C:\Users\alice"}
    win_dir_live = W._win32_windows_dir() if IS_WIN else ""
    try:
        if win_dir_live:
            W.check_write_root(os.path.join(win_dir_live, "Temp"), env_no_sys)
            sys_fallback_blocked = False
        else:
            sys_fallback_blocked = True
    except W.SandboxError:
        sys_fallback_blocked = True
    orig_win_dir_fn = W._win32_windows_dir
    try:
        W._win32_windows_dir = lambda: ""
        try:
            W.check_write_root(r"C:\work\scratch", env_no_sys)
            no_sys_err = ""
        except W.SandboxError as e:
            no_sys_err = str(e)
    finally:
        W._win32_windows_dir = orig_win_dir_fn
    check("Fail-closed SystemRoot: recovers Windows dir via GetWindowsDirectoryW when absent and fails closed if unavailable",
          sys_fallback_blocked and "SystemRoot" in no_sys_err, (win_dir_live, sys_fallback_blocked, no_sys_err))

    part_a_flow()


def part_a_flow():
    section("A-7) Mocked Kernel Execution Flow (Byte-Level Audit)")
    os.environ["WINSBX_TEST_SECRET"] = "must-not-leak"
    try:
        (out, err, rc), api, acl, tmp = run_fake(code="print('hi') # /agent/out/x", path_map={"/agent/out": r"C:\proj\out"}, read_dirs=[str(HERE.parent / "lib")],
                                                 write_dirs=[str(Path(tempfile.gettempdir()) / "winsbx_extra_out")])
    finally:
        os.environ.pop("WINSBX_TEST_SECRET", None)
    check("Returns explicit (stdout, stderr, exit_code) with CRLF normalized to LF", (out, err, rc) == ("hello\n", "", 0) and isinstance(out, str) and isinstance(err, str) and isinstance(rc, int), (out, err, rc))
    ev = api.events
    i = {k: api.index(*k) if isinstance(k, tuple) else api.index(k) for k in
         ("CreateJobObjectW", ("SetInformationJobObject", 9), ("SetInformationJobObject", 4), "CreatePipe", "CreateProcessW", "AssignProcessToJobObject", "ResumeThread")}
    check("Strict security order: Job + limits -> pipes -> suspended CreateProcessW -> AssignProcessToJobObject -> ResumeThread",
          i["CreateJobObjectW"] < i[("SetInformationJobObject", 9)] < i[("SetInformationJobObject", 4)] < i["CreatePipe"] < i["CreateProcessW"] < i["AssignProcessToJobObject"] < i["ResumeThread"], i)
    check("After resume: WaitForSingleObject then unconditional TerminateJobObject", api.index("ResumeThread") < ev.index(("Wait", 30000)) and 124 in api.term_calls, ev)
    ext = W.JOBOBJECT_EXTENDED_LIMIT_INFORMATION.from_buffer_copy(api.limits[9])
    b, fl = ext.BasicLimitInformation, ext.BasicLimitInformation.LimitFlags
    for name in ("KILL_ON_JOB_CLOSE", "ACTIVE_PROCESS", "JOB_TIME", "PROCESS_MEMORY", "JOB_MEMORY", "DIE_ON_UNHANDLED_EXCEPTION", "PRIORITY_CLASS"):
        check(f"Job flag set: JOB_OBJECT_LIMIT_{name}", fl & getattr(W, f"JOB_OBJECT_LIMIT_{name}"), hex(fl))
    check("Memory cap 512 MB enforced per-process and per-job", ext.ProcessMemoryLimit == ext.JobMemoryLimit == 512 * 2**20, (ext.ProcessMemoryLimit, ext.JobMemoryLimit))
    check("ActiveProcessLimit = 2 (anti-fork-bomb) and BELOW_NORMAL_PRIORITY_CLASS", b.ActiveProcessLimit == 2 and b.PriorityClass == W.BELOW_NORMAL_PRIORITY_CLASS)
    check("CPU limit equals wall timeout + 2s grace (in 100ns units)", b.PerJobUserTimeLimit == (30 + W.CPU_GRACE_SECONDS) * 10_000_000, b.PerJobUserTimeLimit)
    check("All 8 UI restriction flags enabled (0xFF)", W.JOBOBJECT_BASIC_UI_RESTRICTIONS.from_buffer_copy(api.limits[4]).UIRestrictionsClass == 0xFF)
    c = api.create
    check("Child created suspended with extended attributes, unicode env, no window, and restricted handle inheritance",
          c["flags"] & W.CREATE_SUSPENDED and c["flags"] & W.EXTENDED_STARTUPINFO_PRESENT and c["flags"] & W.CREATE_UNICODE_ENVIRONMENT and c["flags"] & W.CREATE_NO_WINDOW and c["inherit"] == 1, hex(c["flags"]))
    check("CREATE_BREAKAWAY_FROM_JOB is never set", not c["flags"] & 0x01000000)
    check("Command line invokes interpreter with '-s -B -X utf8 -' (code via stdin)", c["cmdline"].endswith("-s -B -X utf8 -") and c["app"] == os.path.abspath(sys.executable), c["cmdline"])
    sc_attr = [v for a, v in api.attrs if a == W.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES]
    hl_attr = [v for a, v in api.attrs if a == W.PROC_THREAD_ATTRIBUTE_HANDLE_LIST]
    caps = W.SECURITY_CAPABILITIES.from_buffer_copy(sc_attr[0]) if sc_attr else None
    check("AppContainer identity has zero capabilities (no internetClient -> no network)", caps and caps.AppContainerSid == FakeProfile.sid and caps.Capabilities in (None, 0) and caps.CapabilityCount == 0)
    si = c["si"]
    handles = list(ctypes.cast(ctypes.c_char_p(hl_attr[0]), ctypes.POINTER(ctypes.c_void_p * 3)).contents) if hl_attr else []
    check("Inherited handle whitelist contains strictly the 3 stdio pipe handles", handles == [si.StartupInfo.hStdInput, si.StartupInfo.hStdOutput, si.StartupInfo.hStdError]
          and len(set(handles)) == 3 and si.StartupInfo.dwFlags & W.STARTF_USESTDHANDLES, handles)
    wait_at = api.index("Wait", 30000)
    check("Child pipe ends closed in parent after CreateProcessW and before Wait (ensures EOF delivery)",
          len(handles) == 3 and all(i["CreateProcessW"] < api.index("CloseHandle", h) < wait_at for h in handles), (handles, [api.index("CloseHandle", h) for h in handles], wait_at))
    check("AssignProcessToJobObject and ResumeThread both executed", i["AssignProcessToJobObject"] < 10 ** 9 and i["ResumeThread"] < 10 ** 9)
    envtxt = c["env"]
    tmp_real = os.path.realpath(tmp)
    lib_real = os.path.realpath(str(HERE.parent / "lib"))
    exe_dir_real = os.path.realpath(os.path.dirname(os.path.abspath(sys.executable)))
    check("Child environment is sanitized: no host secrets, TEMP/HOME/cwd=scratch, UTF-8, no scientific-only vars",
          "WINSBX_TEST_SECRET" not in envtxt and f"TEMP={tmp_real}" in envtxt and f"HOME={tmp_real}" in envtxt
          and "PYTHONUTF8=1" in envtxt and "MPLBACKEND=" not in envtxt and "OPENBLAS_NUM_THREADS=" not in envtxt
          and os.path.normcase(os.path.realpath(c["cwd"])) == os.path.normcase(tmp_real) and envtxt.endswith("\x00\x00"))
    check("Stdin receives code with path_map applied", api.written == b"print('hi') # C:/proj/out/x", api.written)
    check("ACL grants write only to cwd/write_dirs and read only to interpreter/read_dirs",
          sorted(m for m, _p in acl.calls if m == "w") == ["w", "w"]
          and any(m == "r" and os.path.normcase(os.path.realpath(p)) == os.path.normcase(lib_real) for m, p in acl.calls)
          and any(m == "r" and os.path.normcase(exe_dir_real) in os.path.normcase(os.path.realpath(p)) for m, p in acl.calls)
          and any(m == "w" and os.path.normcase(os.path.realpath(p)) == os.path.normcase(tmp_real) for m, p in acl.calls), acl.calls)
    check("Zero handle leaks and zero double-closes", api.open == set() and not api.double_close, (api.open, api.double_close))

    section("A-8) Fail-Closed Behavior: No Unconfined Process and Zero Leaks on Any Failure")

    def case(label, api, must_not, expect_msg, code=125):
        (o, e, r), api, _a, _t = run_fake(api=api)
        names = [x if isinstance(x, str) else x[0] for x in api.events]
        check(f"{label}: returns {code} 'Sandbox unavailable' without {must_not}", r == code and e.startswith("Sandbox unavailable") and expect_msg in e and must_not not in names, (r, e, names))
        check(f"{label}: zero open handles and zero double-closes", api.open == set() and not api.double_close, (api.open, api.double_close))
        return api, names
    case("CreateJobObjectW failure", FakeApi(fail=["CreateJobObjectW"]), "CreateProcessW", "CreateJobObjectW failed")
    case("Job limits failure", FakeApi(fail=["SetInformationJobObject:9"]), "CreateProcessW", "SetInformationJobObject(limits)")
    case("Job UI restrictions failure", FakeApi(fail=["SetInformationJobObject:4"]), "CreateProcessW", "SetInformationJobObject(ui)")
    case("Second CreatePipe failure", FakeApi(fail=["CreatePipe2"]), "CreateProcessW", "CreatePipe failed")
    case("CreateProcessW failure", FakeApi(fail=["CreateProcessW"]), "ResumeThread", "CreateProcessW failed")
    a, names = case("AssignProcessToJobObject failure", FakeApi(fail=["AssignProcessToJobObject"]), "ResumeThread", "AssignProcessToJobObject failed")
    check("Assign failure terminates suspended process before any code executes", "TerminateProcess" in names)
    case("Unexpected Python exception", FakeApi(raise_in="CreateProcessW"), "ResumeThread", "internal error RuntimeError")
    (o, e, r), api, _a, _t = run_fake(api=FakeApi(hang=True, raise_in="WaitForSingleObject"))
    names = [x if isinstance(x, str) else x[0] for x in api.events]
    check("Unexpected exception after launch terminates job, cancels pending pipe I/O, and leaks zero handles",
          r == 125 and "internal error RuntimeError" in e and "TerminateJobObject" in names
          and "CancelIoEx" in names and api.index("TerminateJobObject", 125) < api.index("CloseHandle", api.job)
          and api.open == set() and not api.double_close, (r, e, names[-8:], api.open))
    parent = tempfile.mkdtemp(prefix="winsbx_prof_")
    inner = os.path.join(parent, "alice")
    os.makedirs(inner)
    saved_prof = os.environ.get("USERPROFILE")
    os.environ["USERPROFILE"] = inner
    try:
        (o, e, r), api, _a, _t = run_fake(api=FakeApi(), tmp=parent)
    finally:
        if saved_prof is None:
            os.environ.pop("USERPROFILE", None)
        else:
            os.environ["USERPROFILE"] = saved_prof
    check("cwd containing USERPROFILE is rejected before any Win32 calls", r == 125 and "contains protected folder" in e and api.events == [], (r, e, api.events))
    fa = FakeApi()
    r = W.run_python_windows("x", 5, None, 512, python_exe=os.path.join(tempfile.gettempdir(), "no_such_python.exe"), _api=fa, _profile=FakeProfile(), _acl=FakeAcl())
    check("Missing interpreter returns 125 with zero Win32 calls", r[2] == 125 and "not found" in r[1] and fa.events == [], (r, fa.events))

    section("A-9) Timeouts, Stream Capture, and Diagnostics")
    (o, e, r), api, _a, _t = run_fake(timeout=1, api=FakeApi(stdout=b"PID 123\r\n", hang=True))
    check("Wall-clock timeout returns 124 with explicit message and preserves partial stdout", r == 124 and "Timed out after 1s" in e and o == "PID 123\n", (r, e, o))
    check("Timeout terminates entire Job Object before joining output threads", 124 in api.term_calls and api.open == set() and not api.double_close)
    (o, e, r), api, _a, _t = run_fake(api=FakeApi(stderr=b"Traceback\r\nMemoryError\r\n", exit_code=1))
    check("MemoryError appends general memory limit hint (512 MB) to stderr",
          r == 1 and "Memory limit reached (512 MB)" in e and "--mem" in e and "arrays/figures" not in e and "MemoryError" in e, e)
    (o, e, r), api, _a, _t = run_fake(api=FakeApi(exit_code=1816, cpu_100ns=int(31.8 * 1e7)))
    check("CPU time limit exceeded appends explicit hint", r == 1816 and "CPU time limit reached" in e, e)
    saved = W.MAX_CAPTURE_BYTES
    W.MAX_CAPTURE_BYTES = 100
    try:
        (o, e, r), api, _a, _t = run_fake(api=FakeApi(stdout_chunks=[b"x" * 60] * 5))
    finally:
        W.MAX_CAPTURE_BYTES = saved
    check("Capture cap stores 100 bytes while draining excess so child never blocks", r == 0 and len(o) == 100, len(o))
    (o, e, r), api, _a, _t = run_fake(api=FakeApi(stdout=b"ok\xff\xfe\r\n"))
    check("Non-UTF-8 bytes are replaced cleanly without raising", r == 0 and o.startswith("ok") and isinstance(o, str))
    (o, e, r), api, _a, _t = run_fake(api=FakeApi(), memory=1, timeout=0)
    ext = W.JOBOBJECT_EXTENDED_LIMIT_INFORMATION.from_buffer_copy(api.limits[9])
    check("Out-of-range limits are clamped before Win32 calls (64 MB, 1s)", ext.ProcessMemoryLimit == 64 * 2**20 and ("Wait", 1000) in api.events)
    (o, e, r), api, _a, _t = run_fake(code=12345, api=FakeApi())
    check("Non-string code input is coerced to string cleanly", r == 0 and api.written == b"12345")

    section("A-10) run_python_core Adapter: Output String Contract")
    td = Path(tempfile.mkdtemp(prefix="winsbx_core_"))
    for d in ("venv/Scripts", "lib", "data", "fonts", "out", "shp", "helpers"):
        (td / d).mkdir(parents=True)
    (td / "venv/Scripts/python.exe").write_bytes(b"MZ")
    core = SimpleNamespace(VENV=td / "venv", LIB_DIR=td / "lib", DATA_DIR=td / "data", FONTS_DIR=td / "fonts", SHP_DIR=td / "shp", HELPERS_DIR=td / "helpers",
                           OUT_DIR=td / "out", TIMEOUT_MAX=120, _clip=lambda s: s,
                           _snapshot=lambda: {f.name: (f.stat().st_mtime_ns, f.stat().st_size) for f in (td / "out").glob("*") if f.is_file()})
    saved = (W._API, W._PROFILE, W._AclManager, W._IS_WINDOWS)
    fake = FakeApi(stdout=b"result\r\n")
    acl = FakeAcl()
    W._API, W._PROFILE, W._AclManager, W._IS_WINDOWS = fake, FakeProfile(), (lambda api, sid: acl), True
    orig_py = W.os.path.isfile
    try:
        W.os.path.isfile = lambda p: True if str(p).endswith("python.exe") else orig_py(p)    # Dummy empty exe; bypass existence check
        txt = W.run_python_core(core, "open('/agent/out/a.png','w')", 40)
        wrote = fake.written
        fake2 = FakeApi(hang=True, stdout=b"x")
        W._API = fake2
        t_txt = W.run_python_core(core, "while True: pass", 3)
        fake3 = FakeApi(fail=["CreateProcessW"])
        W._API = fake3
        s_txt = W.run_python_core(core, "print(1)", 3)
        (td / "venv/Scripts/python.exe").unlink()
        W.os.path.isfile = orig_py
        e_txt = W.run_python_core(core, "print(1)", 3)
    finally:
        W.os.path.isfile = orig_py
        W._API, W._PROFILE, W._AclManager, W._IS_WINDOWS = saved
    check("Success format matches core.run_python (stdout:/exit code:)", txt == "stdout:\nresult\n\nexit code: 0", repr(txt))
    out_real = os.path.realpath(str(td / "out"))
    temp_real = os.path.realpath(tempfile.gettempdir())
    check("Adapter maps /agent/out, sets scientific stack env defaults, and grants read to libs and write only to out/",
          str(td / "out").replace("\\", "/").encode() in wrote
          and any(m == "w" and os.path.normcase(os.path.realpath(p)) == os.path.normcase(out_real) for m, p in acl.calls)
          and all(m == "r" or os.path.normcase(os.path.realpath(p)) == os.path.normcase(out_real)
                  or os.path.normcase(os.path.realpath(p)).startswith(os.path.normcase(temp_real)) for m, p in acl.calls)
          and "MPLBACKEND=Agg" in fake.create["env"] and "OPENBLAS_NUM_THREADS=1" in fake.create["env"] and "OMP_NUM_THREADS=1" in fake.create["env"]
          and not any(x in p for _m, p in acl.calls for x in ("library", "memory_data", "work")), acl.calls)
    check("Timeout string format: 'Timed out after Ns ...'", t_txt.startswith("Timed out after 3s"), t_txt)
    check("Sandbox unavailable format: 'Sandbox unavailable ...'", s_txt.startswith("Sandbox unavailable"), s_txt)
    check("Missing venv format: 'Python venv missing. Run setup.sh first.'", e_txt == "Python venv missing. Run setup.sh first.", e_txt)

    section("A-11) General Process Runner, max_processes, Session Isolation & CLI")
    fa_proc = FakeApi(stdout=b"proc-out\r\n")
    acl_proc = FakeAcl()
    tmp_proc = tempfile.mkdtemp(prefix="winsbx_proc_")
    (p_out, p_err, p_rc) = W.run_process_windows(
        [sys.executable, "--version"], cwd=tmp_proc, timeout=25, memory_limit_mb=256, max_processes=8,
        read_dirs=[str(HERE.parent / "lib")], stdin_data="raw-input", _api=fa_proc, _profile=FakeProfile(), _acl=acl_proc
    )
    ext_proc = W.JOBOBJECT_EXTENDED_LIMIT_INFORMATION.from_buffer_copy(fa_proc.limits[9])
    check("run_process_windows runs arbitrary commands with max_processes=8 and stdin_data",
          (p_out, p_err, p_rc) == ("proc-out\n", "", 0) and ext_proc.BasicLimitInformation.ActiveProcessLimit == 8
          and fa_proc.written == b"raw-input" and fa_proc.create["cmdline"].endswith("--version"),
          (p_out, ext_proc.BasicLimitInformation.ActiveProcessLimit, fa_proc.written, fa_proc.create["cmdline"]))

    fa_str = FakeApi(stdout=b"str-ok\n")
    (s_out, s_err, s_rc) = W.run_process_windows(
        f'"{sys.executable}" -c "print(1)"', cwd=tmp_proc, max_processes=6, _api=fa_str, _profile=FakeProfile(), _acl=FakeAcl()
    )
    ext_str = W.JOBOBJECT_EXTENDED_LIMIT_INFORMATION.from_buffer_copy(fa_str.limits[9])
    check("run_process_windows accepts command string, applies max_processes=6, and describe_limits clamps (1..64)",
          s_rc == 0 and ext_str.BasicLimitInformation.ActiveProcessLimit == 6
          and [W.describe_limits(512, 30, mp)["active_processes"] for mp in (0, 2, 8, 999)] == [1, 2, 8, 64],
          ext_str.BasicLimitInformation.ActiveProcessLimit)

    class PreGrantedAcl(W._AclManager):
        def __init__(self):
            self.sid = 0xABCD0000
            self._aap = 0x11110000
            self.modified = []
            self.revoked = []

        def _masks(self, path):
            return (W.WRITE_MASK, W.READ_MASK)

        def _modify(self, path, mask, mode):
            self.modified.append((path, mask, mode))

        def revoke(self, path):
            self.revoked.append(path)

        def close(self):
            pass

    W._GRANTED.clear()
    W._save_persisted_grants([])
    pre_acl = PreGrantedAcl()
    pre_path = os.path.join(tmp_proc, "pre_granted_python_dir")
    os.makedirs(pre_path, exist_ok=True)
    pre_acl.ensure(pre_path, "r", persist=True)
    persisted_now = W._load_persisted_grants()
    check("ensure records path in _GRANTED and .winsbx_granted_records even if own SID ACE already exists",
          pre_path in W._GRANTED and pre_path in persisted_now and pre_acl.modified == [],
          (W._GRANTED, persisted_now, pre_acl.modified))
    W._GRANTED.clear()
    W._save_persisted_grants([])

    s1, s2 = W._generate_session_profile_name(), W._generate_session_profile_name()
    check("Session isolation generates unique non-colliding AppContainer profile names",
          s1 != s2 and s1.startswith(W.PROFILE_NAME + ".s_") and s2.startswith(W.PROFILE_NAME + ".s_"), (s1, s2))

    class FakeK32Alive:
        def __init__(self, err):
            self._err = err

        def OpenProcess(self, access, inherit, pid):
            return 0

        def last_error(self):
            return self._err
    check("_alive(pid) treats ERROR_INVALID_PARAMETER (87) as dead and ERROR_ACCESS_DENIED (5) as alive",
          _alive(99999, _k32=FakeK32Alive(87)) is False and _alive(99999, _k32=FakeK32Alive(5)) is True)

    cli_captured = {}

    def fake_cli_runner(cmd, **kw):
        cli_captured["cmd"] = cmd
        cli_captured["kw"] = kw
        return ("cli-stdout\n", "", 0)
    rc_cli = W.cli_main([
        "--ro-bind", "C:\\ro1", "--ro-bind", "C:\\ro2",
        "--bind", "C:\\rw1", "--mem", "1024", "--timeout", "45",
        "--max-procs", "6", "--env", "FOO=BAR", "--isolate-session",
        "--", sys.executable, "-c", "print(1)"
    ], _runner=fake_cli_runner)
    check("CLI (--ro-bind, --bind, --mem, --timeout, --max-procs, --env, --isolate-session, -- <cmd>) parses and forwards args",
          rc_cli == 0 and cli_captured.get("cmd") == [sys.executable, "-c", "print(1)"]
          and cli_captured["kw"]["read_dirs"] == ["C:\\ro1", "C:\\ro2"]
          and cli_captured["kw"]["write_dirs"] == ["C:\\rw1"]
          and cli_captured["kw"]["memory_limit_mb"] == 1024
          and cli_captured["kw"]["timeout"] == 45
          and cli_captured["kw"]["max_processes"] == 6
          and cli_captured["kw"]["env"] == {"FOO": "BAR"}
          and cli_captured["kw"]["isolate_session"] is True,
          cli_captured)

    section("A-12) Security & Concurrency Hardening")
    ext_exe = r"C:\Users\alice\tools\my_tool.exe"
    check("_exe_roots grants read only to [exe] for non-Python binaries without exposing parent folder",
          W._exe_roots(ext_exe) == [ext_exe] and r"C:\Users\alice\tools" not in W._exe_roots(ext_exe),
          W._exe_roots(ext_exe))
    non_py_dir = tempfile.mkdtemp(prefix="winsbx_dl_")
    non_py_bin = os.path.join(non_py_dir, "custom_tool.exe")
    Path(non_py_bin).write_bytes(b"MZ")
    acl_non_py = FakeAcl()
    non_py_dir_real = os.path.realpath(non_py_dir)
    non_py_bin_real = os.path.realpath(non_py_bin)
    W.run_process_windows([non_py_bin, "--arg"], cwd=tmp_proc, _api=FakeApi(stdout=b"ok\n"), _profile=FakeProfile(), _acl=acl_non_py)
    check("run_process_windows for non-Python binary grants ACL only on the executable file, not its parent dir",
          any(m == "r" and os.path.normcase(os.path.realpath(p)) == os.path.normcase(non_py_bin_real) for m, p in acl_non_py.calls)
          and not any(m == "r" and os.path.normcase(os.path.realpath(p)) == os.path.normcase(non_py_dir_real) for m, p in acl_non_py.calls),
          acl_non_py.calls)

    class DenyAcl(W._AclManager):
        def __init__(self):
            self.sid = 0xABCD0000
            self._aap = 0x11110000
            self.persist = False

        def _masks(self, path):
            return (0, 0, W.READ_MASK)

        def close(self):
            pass

    deny_acl = DenyAcl()
    try:
        deny_acl.ensure(non_py_bin, "r")
        deny_raised = ""
    except W.SandboxError as e:
        deny_raised = str(e)
    check("Explicit DENY ACE (ACCESS_DENIED_ACE_TYPE=1) subtracts deny mask and raises SandboxError",
          "explicit DENY ACE" in deny_raised and W.ACCESS_DENIED_ACE_TYPE == 1, deny_raised)

    with W._RUNS_LOCK:
        W._ACTIVE_RUNS += 1
    try:
        active_problems = W.cleanup_sandbox()
    finally:
        with W._RUNS_LOCK:
            W._ACTIVE_RUNS = max(0, W._ACTIVE_RUNS - 1)
    check("cleanup_sandbox rejects execution while in-process runs are active (_ACTIVE_RUNS > 0)",
          active_problems == ["cleanup_sandbox rejected: active executions in progress"] and W._ACTIVE_RUNS == 0,
          active_problems)

    check("Process-scoped _atexit_cleanup handler is registered/callable",
          callable(getattr(W, "_atexit_cleanup", None)))

    orphan_name = W.PROFILE_NAME + ".s_99999_deadbeef"
    W._record_session_profile(orphan_name)
    discovered = W._discover_orphan_session_profiles()
    deleted_profiles = []

    class FakeCleanupApi(FakeApi):
        def ConvertStringSidToSidW(self, s, p):
            p._obj.value = 0x22220000
            return 1

        def LocalFree(self, p):
            return 0

        def FreeSid(self, p):
            return 0

        def CreateAppContainerProfile(self, name, disp, desc, caps, cnt, psid):
            psid._obj.value = 0x33330000
            return 0

        def DeleteAppContainerProfile(self, name):
            deleted_profiles.append(name)
            return 0
    W.cleanup_sandbox(_api=FakeCleanupApi())
    check("Orphaned session crash recovery discovers and deletes dead ephemeral profiles (s_*)",
          orphan_name in discovered and orphan_name in deleted_profiles and orphan_name not in W._load_persisted_sessions(),
          (discovered, deleted_profiles))

    env_ext = {"USERPROFILE": r"C:\Users\alice", "SystemRoot": r"C:\Windows", "ProgramFiles": r"C:\Program Files", "ProgramData": r"C:\ProgramData"}

    def ext_refused_w(p):
        try:
            W.check_write_root(p, env_ext)
            return False
        except W.SandboxError:
            return True
    check(r"Extended path prefix validation: allows \\?\C:\work\out and rejects \\.\ device namespace, \\?\C:\Users\alice, \\?\C:, and \\?\UNC\srv\share",
          not ext_refused_w(r"\\?\C:\work\out") and ext_refused_w(r"\\.\D:\scratch")
          and ext_refused_w(r"\\?\C:\Users\alice") and ext_refused_w(r"\\?\C:")
          and ext_refused_w(r"\\?\UNC\srv\share"))

    fake_py_tool = r"C:\Users\alice\tools\my_python_tool.exe"
    check("_exe_roots matches ('python.exe', 'python3.exe', 'pythonw.exe') strictly; my_python_tool.exe stays single-file",
          W._exe_roots(fake_py_tool) == [fake_py_tool] and W.PYTHON_EXE_NAMES == ("python.exe", "python3.exe", "pythonw.exe"),
          W._exe_roots(fake_py_tool))

    dead_session = f"{W.PROFILE_NAME}.s_11111_deadbeef"
    live_session = f"{W.PROFILE_NAME}.s_22222_cafebabe"
    W._record_session_profile(dead_session)
    W._record_session_profile(live_session)
    deleted_sessions = []

    class FakeCleanupApiSessions(FakeApi):
        def ConvertStringSidToSidW(self, s, p):
            p._obj.value = 0x22220000
            return 1

        def LocalFree(self, p):
            return 0

        def FreeSid(self, p):
            return 0

        def CreateAppContainerProfile(self, name, disp, desc, caps, cnt, psid):
            psid._obj.value = 0x33330000
            return 0

        def DeleteAppContainerProfile(self, name):
            deleted_sessions.append(name)
            return 0
    W.cleanup_sandbox(_api=FakeCleanupApiSessions(), _pid_checker=lambda pid: pid == 22222)
    remaining_sessions = W._load_persisted_sessions()
    W._unrecord_session_profile(live_session)
    check("cleanup_sandbox deletes dead-PID session (11111) while preserving live-PID session (22222)",
          dead_session in deleted_sessions and live_session not in deleted_sessions and remaining_sessions == [live_session],
          (deleted_sessions, remaining_sessions))

    shared_path = os.path.join(tmp_proc, "shared_persist_dir")
    W._GRANTED[shared_path] = "r"
    own_ephem_name = f"{W.PROFILE_NAME}.s_{os.getpid()}_aabbccdd"
    own_sc = tempfile.mkdtemp(prefix="winsbx_atexit_sc_")
    W._OWN_SCRATCH_DIRS.add(own_sc)
    W._OWN_EPHEMERAL_SESSIONS[own_ephem_name] = (None, None, [])
    atexit_deleted = []

    class FakeAtexitApi(FakeApi):
        def DeleteAppContainerProfile(self, name):
            atexit_deleted.append(name)
            return 0
    W._atexit_cleanup(_api=FakeAtexitApi())
    check("_atexit_cleanup removes only own ephemeral session & scratch without touching shared PROFILE_NAME or _GRANTED",
          own_ephem_name in atexit_deleted and W.PROFILE_NAME not in atexit_deleted
          and shared_path in W._GRANTED and not os.path.exists(own_sc),
          (atexit_deleted, W._GRANTED, os.path.exists(own_sc)))
    W._GRANTED.clear()

    pool_deleted = []

    class FakePoolApi(FakeApi):
        def DeleteAppContainerProfile(self, name):
            pool_deleted.append(name)
            return 0

    class FakePoolProf:
        def __init__(self, n):
            self.name = n
            self.closed = False

        def close(self):
            self.closed = True

    p_ready_name = f"{W.PROFILE_NAME}.s_{os.getpid()}_11223344"
    p_retire_name = f"{W.PROFILE_NAME}.s_{os.getpid()}_55667788"
    p_ready_obj, p_retire_obj = FakePoolProf(p_ready_name), FakePoolProf(p_retire_name)
    W._record_session_profile(p_ready_name, ())
    W._record_session_profile(p_retire_name, ())
    fp_api = FakePoolApi()
    with W._POOL_LOCK:
        W._POOL_READY.append((p_ready_name, p_ready_obj))
        W._POOL_RETIRE.append((fp_api, p_retire_obj, p_retire_name))
    W._drain_ephemeral_pool(api=fp_api, discard_ready=True)
    check("Ephemeral session pool drain deletes all pre-warmed and retired profiles and clears session records",
          p_ready_name in pool_deleted and p_retire_name in pool_deleted
          and p_ready_obj.closed and p_retire_obj.closed
          and W._POOL_READY == [] and W._POOL_RETIRE == []
          and p_ready_name not in W._load_persisted_sessions() and p_retire_name not in W._load_persisted_sessions(),
          (pool_deleted, W._POOL_READY, W._POOL_RETIRE, W._load_persisted_sessions()))

    class FakeAceApi:
        def __init__(self):
            # ACE 1: DENY with INHERIT_ONLY_ACE (0x08) -> must be ignored for the container itself
            self.ace1 = (ctypes.c_char * 16).from_buffer_copy(
                bytes([W.ACCESS_DENIED_ACE_TYPE, W.INHERIT_ONLY_ACE, 16, 0]) + (W.READ_MASK).to_bytes(4, "little") + (0xABCD0000).to_bytes(8, "little")
            )
            # ACE 2: ALLOW without INHERIT_ONLY_ACE (0x03 = OI|CI) -> must count
            self.ace2 = (ctypes.c_char * 16).from_buffer_copy(
                bytes([W.ACCESS_ALLOWED_ACE_TYPE, W.SUB_CONTAINERS_AND_OBJECTS_INHERIT, 16, 0]) + (W.READ_MASK).to_bytes(4, "little") + (0xABCD0000).to_bytes(8, "little")
            )

        def ConvertStringSidToSidW(self, s, p):
            p._obj.value = 0x11110000
            return 1

        def GetNamedSecurityInfoW(self, path, obj_type, info, owner, grp, dacl_ref, sacl, sd_ref):
            dacl_ref._obj.value = 0x55550000
            sd_ref._obj.value = 0x66660000
            return 0

        def GetAclInformation(self, dacl, info_ref, size, cls):
            info_ref._obj.AceCount = 2
            return 1

        def GetAce(self, dacl, idx, pace_ref):
            pace_ref._obj.value = ctypes.addressof(self.ace1 if idx == 0 else self.ace2)
            return 1

        def EqualSid(self, sid1, sid2):
            return 1 if sid2 == 0xABCD0000 else 0

        def LocalFree(self, p):
            return 0

    acl_inh = W._AclManager(FakeAceApi(), 0xABCD0000, persist=False)
    eff_m, own_m, deny_m = acl_inh._masks("C:\\dummy")
    acl_inh.close()
    check("_masks ignores INHERIT_ONLY_ACE (0x08) entries when computing effective permissions",
          W.INHERIT_ONLY_ACE == 0x08 and deny_m == 0 and eff_m == W.READ_MASK and own_m == W.READ_MASK,
          (eff_m, own_m, deny_m))

    crashed_sess = f"{W.PROFILE_NAME}.s_33333_deadcafe"
    crashed_dir1 = os.path.join(tmp_proc, "crashed_ro_dir")
    crashed_dir2 = os.path.join(tmp_proc, "crashed_rw_dir")
    os.makedirs(crashed_dir1, exist_ok=True)
    os.makedirs(crashed_dir2, exist_ok=True)
    W._record_session_profile(crashed_sess, [crashed_dir1, crashed_dir2])
    smap_loaded = W._load_persisted_session_map()
    revoked_in_crash = []
    deleted_in_crash = []

    class FakeCrashRecoveryApi(FakeApi):
        def ConvertStringSidToSidW(self, s, p):
            p._obj.value = 0x22220000
            return 1

        def LocalFree(self, p):
            return 0

        def FreeSid(self, p):
            return 0

        def CreateAppContainerProfile(self, name, disp, desc, caps, cnt, psid):
            psid._obj.value = 0x33330000
            return 0

        def DeriveAppContainerSidFromAppContainerName(self, name, psid):
            psid._obj.value = 0x44440000
            return 0

        def GetNamedSecurityInfoW(self, path, obj_type, info, owner, grp, dacl_ref, sacl, sd_ref):
            dacl_ref._obj.value = 0x55550000
            sd_ref._obj.value = 0x66660000
            return 0

        def SetEntriesInAclW(self, count, ea_ref, old_dacl, new_dacl_ref):
            if ea_ref._obj.grfAccessMode == W.REVOKE_ACCESS:
                revoked_in_crash.append(ea_ref._obj.Trustee.ptstrName)
            new_dacl_ref._obj.value = 0x77770000
            return 0

        def SetNamedSecurityInfoW(self, path, obj_type, info, owner, grp, dacl, sacl):
            return 0

        def DeleteAppContainerProfile(self, name):
            deleted_in_crash.append(name)
            return 0

    W.cleanup_sandbox(_api=FakeCrashRecoveryApi(), _pid_checker=lambda pid: False)
    check("Crashed session recovery persists paths in .winsbx_sessions_records and revokes dead session SID ACEs before deleting profile",
          smap_loaded.get(crashed_sess) == [crashed_dir1, crashed_dir2]
          and revoked_in_crash.count(0x44440000) == 2 and crashed_sess in deleted_in_crash,
          (smap_loaded, revoked_in_crash, deleted_in_crash))

    class FakeK32UnknownErr:
        def OpenProcess(self, access, inherit, pid):
            return 0

        def last_error(self):
            return 1455
    check("_is_pid_alive fails safe: returns False only on error 87; returns True on error 5 or unknown error (1455)",
          W._is_pid_alive(999, _k32=FakeK32Alive(87)) is False
          and W._is_pid_alive(999, _k32=FakeK32Alive(5)) is True
          and W._is_pid_alive(999, _k32=FakeK32UnknownErr()) is True
          and _alive(999, _k32=FakeK32UnknownErr()) is True)

    ver_py = os.path.join(tmp_proc, "python3.13.exe")
    Path(ver_py).write_bytes(b"MZ")
    check("_exe_roots accepts versioned interpreter names (python3.13.exe) while keeping my_python_tool.exe single-file",
          W._is_python_interpreter_name("python3.13.exe") and not W._is_python_interpreter_name("my_python_tool.exe")
          and [os.path.normcase(os.path.realpath(p)) for p in W._exe_roots(ver_py)] == [os.path.normcase(os.path.realpath(tmp_proc))],
          (W._exe_roots(ver_py), tmp_proc))
    (_o_dll, err_dll, rc_dll) = W.run_process_windows(
        [non_py_bin], cwd=tmp_proc, _api=FakeApi(exit_code=W.STATUS_DLL_NOT_FOUND), _profile=FakeProfile(), _acl=FakeAcl()
    )
    (_o_dll2, err_dll2, rc_dll2) = W.run_process_windows(
        [non_py_bin], cwd=tmp_proc, _api=FakeApi(exit_code=W.STATUS_DLL_INIT_FAILED), _profile=FakeProfile(), _acl=FakeAcl()
    )
    (_o_dll3, err_dll3, rc_dll3) = W.run_process_windows(
        [non_py_bin], cwd=tmp_proc, read_dirs=[non_py_dir], _api=FakeApi(exit_code=W.STATUS_DLL_INIT_FAILED), _profile=FakeProfile(), _acl=FakeAcl()
    )
    check("Non-Python DLL hints: unbound parent suggests --ro-bind on 0xC0000135/0xC0000142; bound parent on 0xC0000142 reports USER32/WinSta0 AppContainer limit",
          rc_dll == W.STATUS_DLL_NOT_FOUND and "--ro-bind" in err_dll and non_py_dir in err_dll
          and rc_dll2 == W.STATUS_DLL_INIT_FAILED and "--ro-bind" in err_dll2 and non_py_dir in err_dll2
          and rc_dll3 == W.STATUS_DLL_INIT_FAILED and "--ro-bind" not in err_dll3 and "USER32.dll" in err_dll3 and "WinSta0" in err_dll3,
          (rc_dll, err_dll, rc_dll2, err_dll2, rc_dll3, err_dll3))

    fa_mtx = FakeApi()
    fa_mtx.mutex_wait_rc = W.WAIT_ABANDONED
    with W._AclPathLock(tmp_proc, api=fa_mtx):
        pass
    fa_mtx_ok = FakeApi()
    fa_mtx_ok.mutex_wait_rc = W.WAIT_OBJECT_0
    with W._AclPathLock(tmp_proc, api=fa_mtx_ok):
        pass
    check("_AclPathLock acquires Local\\WinWrapAclGlobal mutex, treats WAIT_ABANDONED (0x80) as valid, and releases/closes handles cleanly",
          W.WAIT_ABANDONED == 0x80 and fa_mtx.mutex_names == ["Local\\WinWrapAclGlobal"]
          and len(fa_mtx.mutex_released) == 1 and not fa_mtx.open and not fa_mtx.double_close
          and len(fa_mtx_ok.mutex_released) == 1 and not fa_mtx_ok.open and not fa_mtx_ok.double_close,
          (fa_mtx.mutex_names, fa_mtx.mutex_released, fa_mtx.open, fa_mtx.double_close))

    bad_raw_paths = [
        r"\??\C:\Windows",
        r"\\.\C:\Windows",
        r"\\?\UNC\srv\share",
        r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\foo",
        "C:Windows",
        "C:rel_sub",
        os.path.join(tmp_proc, "note.txt:hidden_stream"),
        tmp_proc + ":dir_stream",
        tmp_proc + "\x00bad",
    ]
    raw_bad_blocked = []
    for bp in bad_raw_paths:
        ok_r = ok_w = False
        try:
            W.check_read_root(bp)
        except W.SandboxError:
            ok_r = True
        try:
            W.check_write_root(bp)
        except W.SandboxError:
            ok_w = True
        _o_b, _e_b, rc_b_ro = W.run_process_windows([sys.executable, "-c", "pass"], cwd=tmp_proc, read_dirs=[bp], _api=FakeApi(), _profile=FakeProfile(), _acl=FakeAcl())
        _o_b2, _e_b2, rc_b_rw = W.run_process_windows([sys.executable, "-c", "pass"], cwd=tmp_proc, write_dirs=[bp], _api=FakeApi(), _profile=FakeProfile(), _acl=FakeAcl())
        raw_bad_blocked.append((bp, ok_r and ok_w and rc_b_ro == W.EXIT_SANDBOX and rc_b_rw == W.EXIT_SANDBOX))
    check("Raw path guard rejects \\??\\, \\\\.\\, \\\\?\\UNC, \\\\?\\Volume, drive-relative C:foo, NTFS ADS (:stream), and NUL before normalization or disk access",
          all(ok for _, ok in raw_bad_blocked), raw_bad_blocked)

    anc_parent = os.path.join(tmp_proc, "anc_parent")
    anc_child = os.path.join(anc_parent, "child_sub")
    os.makedirs(anc_child, exist_ok=True)
    anc_parent_real = os.path.realpath(anc_parent)
    anc_child_real = os.path.realpath(anc_child)
    acl_dedup = FakeAcl()
    (_do, _de, drc) = W.run_process_windows(
        [sys.executable, "-c", "pass"], cwd=anc_parent, read_dirs=[anc_child], write_dirs=[anc_child],
        _api=FakeApi(stdout=b"ok\n"), _profile=FakeProfile(), _acl=acl_dedup,
    )
    check("Ancestor deduplication drops child read/write ACL grants already covered by a parent writable directory",
          drc == 0 and any(m == "w" and os.path.normcase(os.path.realpath(p)) == os.path.normcase(anc_parent_real) for m, p in acl_dedup.calls)
          and not any(os.path.normcase(os.path.realpath(p)) == os.path.normcase(anc_child_real) for _, p in acl_dedup.calls),
          acl_dedup.calls)

    missing_cwd = os.path.join(tmp_proc, "does_not_exist_cwd_xyz")
    file_cwd = os.path.join(tmp_proc, "not_a_dir.txt")
    Path(file_cwd).write_text("x", encoding="utf-8")
    fa_mcwd = FakeApi()
    (_mo, merr, mrc) = W.run_process_windows([sys.executable, "-c", "pass"], cwd=missing_cwd, _api=fa_mcwd, _profile=FakeProfile(), _acl=FakeAcl())
    (_fo, ferr, frc) = W.run_process_windows([sys.executable, "-c", "pass"], cwd=file_cwd, _api=FakeApi(), _profile=FakeProfile(), _acl=FakeAcl())
    check("Explicit nonexistent or non-directory cwd fails closed with exit 125 without creating the directory on disk",
          mrc == W.EXIT_SANDBOX and "working directory does not exist" in merr and not os.path.exists(missing_cwd) and fa_mcwd.events == []
          and frc == W.EXIT_SANDBOX and "not a directory" in ferr,
          (mrc, merr, os.path.exists(missing_cwd), frc, ferr))

    test_rec_file = os.path.join(tmp_proc, "atomic_test.records")
    with W._InterProcessLock(W.RECORDS_LOCK_FILE, exclusive=True):
        W._atomic_write_lines(test_rec_file, ["pathA", "pathB", "pathA"])
    read_back = Path(test_rec_file).read_text(encoding="utf-8").splitlines()
    W._atomic_write_lines(test_rec_file, [])
    check("_InterProcessLock and _atomic_write_lines deduplicate entries and unlink file when empty",
          read_back == ["pathA", "pathB"] and not os.path.exists(test_rec_file), read_back)

    check("OVERLAPPED (32 bytes on x64) plus LockFileEx (6 args), UnlockFileEx (5 args), CreateMutexW, ReleaseMutex, GetFileType, PeekNamedPipe, and GetWindowsDirectoryW are in _SIGNATURES (39 functions)",
          ctypes.sizeof(W.OVERLAPPED) == 32 and len(W._SIGNATURES) == 39
          and W._SIGNATURES["LockFileEx"] == ("kernel32", W.c_int32, [W.c_void_p, W.c_uint32, W.c_uint32, W.c_uint32, W.c_uint32, W.c_void_p])
          and W._SIGNATURES["UnlockFileEx"] == ("kernel32", W.c_int32, [W.c_void_p, W.c_uint32, W.c_uint32, W.c_uint32, W.c_void_p])
          and W._SIGNATURES["CreateMutexW"] == ("kernel32", W.c_void_p, [W.c_void_p, W.c_int32, W.c_wchar_p])
          and W._SIGNATURES["ReleaseMutex"] == ("kernel32", W.c_int32, [W.c_void_p])
          and W._SIGNATURES["GetWindowsDirectoryW"] == ("kernel32", W.c_uint32, [W.c_void_p, W.c_uint32]))

    acl_blocked_by_cleanup = FakeAcl()
    fa_lock_busy = FakeApi(fail=["LockFileEx"])
    (b_out, b_err, b_rc) = W.run_process_windows(
        [sys.executable, "-c", "print(1)"], cwd=tmp_proc, _api=fa_lock_busy, _profile=FakeProfile(), _acl=acl_blocked_by_cleanup
    )
    check("Shared lock acquired at start of run_process_windows: exits 125 immediately on ERROR_LOCK_VIOLATION (33) before touching ACLs or Job",
          b_rc == 125 and b_err == "Sandbox unavailable: a global cleanup operation is currently in progress, please retry."
          and acl_blocked_by_cleanup.calls == [] and fa_lock_busy.events == [] and W._ACTIVE_RUNS == 0,
          (b_rc, b_err, acl_blocked_by_cleanup.calls, fa_lock_busy.events, W._ACTIVE_RUNS))

    check("ACTIVE_LOCK_FILE and RECORDS_LOCK_FILE reside in %TEMP% so read-only lib/ installs still work",
          os.path.dirname(W.ACTIVE_LOCK_FILE) == tempfile.gettempdir() and os.path.dirname(W.RECORDS_LOCK_FILE) == tempfile.gettempdir(),
          (W.ACTIVE_LOCK_FILE, W.RECORDS_LOCK_FILE))

    fsync_called = []
    orig_fsync = W.os.fsync

    def spy_fsync(fd):
        fsync_called.append(fd)
        return orig_fsync(fd)
    W.os.fsync = spy_fsync
    try:
        fsync_test_file = os.path.join(tmp_proc, "fsync_test.records")
        W._atomic_write_lines(fsync_test_file, ["line1"])
        W._atomic_write_lines(fsync_test_file, [])
    finally:
        W.os.fsync = orig_fsync
    check("_atomic_write_lines calls os.fsync(f.fileno()) before os.replace for crash durability",
          len(fsync_called) == 1, fsync_called)

    env_dos83 = {
        "USERPROFILE": r"C:\Users\alice",
        "SystemRoot": r"C:\Windows",
        "ProgramFiles": r"C:\Program Files",
        "ProgramFiles(x86)": r"C:\Program Files (x86)",
        "ProgramData": r"C:\ProgramData",
    }

    def dos83_refused_w(p):
        try:
            W.check_write_root(p, env_dos83)
            return False
        except W.SandboxError:
            return True

    def dos83_refused_r(p):
        try:
            W.check_read_root(p, env_dos83)
            return False
        except W.SandboxError:
            return True
    check("DOS 8.3 short-name expansion blocks C:\\PROGRA~1, C:\\PROGRA~2, C:\\PROGRA~3, and C:\\DOCUME~1\\alice",
          dos83_refused_w(r"C:\PROGRA~1\MyApp") and dos83_refused_w(r"C:\PROGRA~2\MyApp")
          and dos83_refused_w(r"C:\PROGRA~3\MyApp") and dos83_refused_w(r"C:\DOCUME~1\alice")
          and dos83_refused_r(r"C:\DOCUME~1\alice") and W._canonical(r"C:\PROGRA~1\x") == W._canonical(r"C:\Program Files\x"))

    real_target_dir = os.path.join(tmp_proc, "real_target")
    os.makedirs(real_target_dir, exist_ok=True)
    link_write_dir = os.path.join(tmp_proc, "symlink_or_junction_root")
    symlink_created = False
    try:
        os.symlink(real_target_dir, link_write_dir, target_is_directory=True)
        symlink_created = True
    except OSError:
        symlink_created = False
    orig_islink = W.os.path.islink
    try:
        if not symlink_created:
            W.os.path.islink = lambda p: True if str(p) == link_write_dir else orig_islink(p)
        try:
            W.check_write_root(link_write_dir, env_dos83)
            junc_err = ""
        except W.SandboxError as e:
            junc_err = str(e)
        fa_junc = FakeApi()
        acl_junc = FakeAcl()
        (_jo, je, jrc) = W.run_process_windows(
            [sys.executable, "-c", "print(1)"], cwd=link_write_dir, _api=fa_junc, _profile=FakeProfile(), _acl=acl_junc
        )
    finally:
        W.os.path.islink = orig_islink
    check("Symlink/junction writable root rejected with SandboxError (exit 125) before any Win32 call",
          "refusing symlink/junction as writable root" in junc_err and jrc == 125
          and "refusing symlink/junction as writable root" in je and fa_junc.events == [] and acl_junc.calls == [],
          (junc_err, jrc, je, fa_junc.events, acl_junc.calls))

    reparse_dir = os.path.join(tmp_proc, "ntfs_reparse_junction_mock")
    os.makedirs(reparse_dir, exist_ok=True)
    orig_lstat = W.os.lstat
    orig_is_win = W._IS_WINDOWS
    orig_islink2 = W.os.path.islink
    try:
        W._IS_WINDOWS = True
        W.os.path.islink = lambda p: False
        W.os.lstat = lambda p: SimpleNamespace(st_file_attributes=W.FILE_ATTRIBUTE_REPARSE_POINT) if str(p) == reparse_dir else orig_lstat(p)
        reparse_detected = W._is_link_or_junction(reparse_dir)
        try:
            W.check_write_root(reparse_dir, env_dos83)
            rp_err = ""
        except W.SandboxError as e:
            rp_err = str(e)
        fa_rp = FakeApi()
        acl_rp = FakeAcl()
        (_rpo, rpe, rprc) = W.run_process_windows(
            [sys.executable, "-c", "print(1)"], cwd=reparse_dir, _api=fa_rp, _profile=FakeProfile(), _acl=acl_rp
        )
    finally:
        W.os.lstat = orig_lstat
        W._IS_WINDOWS = orig_is_win
        W.os.path.islink = orig_islink2
    check("NTFS directory junction (FILE_ATTRIBUTE_REPARSE_POINT=0x0400) rejected even when os.path.islink is False",
          W.FILE_ATTRIBUTE_REPARSE_POINT == 0x0400 and reparse_detected
          and "refusing symlink/junction as writable root" in rp_err
          and rprc == 125 and "refusing symlink/junction as writable root" in rpe
          and fa_rp.events == [] and acl_rp.calls == [],
          (reparse_detected, rp_err, rprc, rpe, fa_rp.events, acl_rp.calls))

    class FakeStaleProfileApi(FakeApi):
        def __init__(self, fail_first_n=1, stdout=b"RECOVERED\n"):
            super().__init__(stdout=stdout)
            self.fail_first_n = fail_first_n
            self.profile_creates = []
            self.freed_sids = []
            self.create_attempts = 0

        def CreateAppContainerProfile(self, name, disp, desc, caps, cnt, psid):
            self.profile_creates.append(name)
            psid._obj.value = 0x55550000 + len(self.profile_creates) * 0x10
            return 0

        def FreeSid(self, sid):
            self.freed_sids.append(sid)
            return 0

        def CreateProcessW(self, *args):
            self.create_attempts += 1
            if self.create_attempts <= self.fail_first_n:
                self.err = W.ERROR_FILE_NOT_FOUND
                return 0
            if len(self.pipes) >= 2:
                self.read_data[self.pipes[-2][0]] = list(self._stdout)
            return super().CreateProcessW(*args)

    saved_global_profile = W._PROFILE
    try:
        W._PROFILE = None
        fa_rec1 = FakeStaleProfileApi(fail_first_n=1, stdout=b"RECOVERED\n")
        acl_rec1 = FakeAcl()
        r1_out, r1_err, r1_rc = W.run_process_windows(
            [sys.executable, "-c", "pass"], cwd=tmp_proc, _api=fa_rec1, _profile=None, _acl=acl_rec1
        )
        W._PROFILE = None
        fa_rec2 = FakeStaleProfileApi(fail_first_n=99, stdout=b"NEVER\n")
        acl_rec2 = FakeAcl()
        r2_out, r2_err, r2_rc = W.run_process_windows(
            [sys.executable, "-c", "pass"], cwd=tmp_proc, _api=fa_rec2, _profile=None, _acl=acl_rec2
        )
    finally:
        W._PROFILE = saved_global_profile
    check("Shared-mode stale _PROFILE recovery rebuilds profile once on Win32 error 2, re-ensures ACLs, and caps retries to 1",
          r1_rc == 0 and r1_out == "RECOVERED\n" and fa_rec1.create_attempts == 2
          and len(fa_rec1.profile_creates) == 2 and 0x55550010 in fa_rec1.freed_sids
          and not fa_rec1.open and not fa_rec1.double_close and len(acl_rec1.calls) >= 4
          and r2_rc == 125 and "Win32 error 2" in r2_err and fa_rec2.create_attempts == 2
          and len(fa_rec2.profile_creates) == 2 and not fa_rec2.open and not fa_rec2.double_close,
          (r1_rc, r1_out, r1_err, fa_rec1.create_attempts, fa_rec1.profile_creates, fa_rec1.freed_sids,
           r2_rc, r2_err, fa_rec2.create_attempts))

    (_o101_1, err101_1, rc101_1) = W.run_process_windows(
        [sys.executable, "-c", "pass"], cwd=tmp_proc, max_processes=1, _api=FakeApi(exit_code=101), _profile=FakeProfile(), _acl=FakeAcl()
    )
    (_o101_2, err101_2, rc101_2) = W.run_process_windows(
        [sys.executable, "-c", "pass"], cwd=tmp_proc, max_processes=2, _api=FakeApi(exit_code=101), _profile=FakeProfile(), _acl=FakeAcl()
    )
    check("Venv max_processes=1 diagnostic hint appears on Python exit_code 101 (and is omitted when max_processes=2)",
          rc101_1 == 101 and "--max-procs 2" in err101_1 and "max_processes >= 2" in err101_1
          and rc101_2 == 101 and "--max-procs 2" not in err101_2,
          (rc101_1, err101_1, rc101_2, err101_2))

    # Security hardening unit checks: non-PE command[0], forged pyvenv.cfg, and shared-mode ACL rollback on CreateProcessW failure
    sec_tmp = tempfile.mkdtemp(prefix="winsbx_sec_")
    try:
        non_pe_secret = os.path.join(sec_tmp, "id_rsa")
        Path(non_pe_secret).write_text("PRIVATE-KEY-MATERIAL\n", encoding="utf-8")
        fake_secret_dir = os.path.join(sec_tmp, "fake_ssh")
        os.makedirs(fake_secret_dir, exist_ok=True)
        forged_venv = os.path.join(sec_tmp, "forged_venv")
        os.makedirs(os.path.join(forged_venv, "Scripts"), exist_ok=True)
        forged_py = os.path.join(forged_venv, "Scripts", "python.exe")
        Path(forged_py).write_bytes(b"MZ-fake-cmd")
        Path(os.path.join(forged_venv, "pyvenv.cfg")).write_text(f"home = {fake_secret_dir}\n", encoding="utf-8")

        acl_nonpe, fa_nonpe = FakeAcl(), FakeApi()
        _o_np, err_np, rc_np = W.run_process_windows(
            [non_pe_secret], cwd=tmp_proc, _api=fa_nonpe, _profile=FakeProfile(), _acl=acl_nonpe
        )
        acl_fv, fa_fv = FakeAcl(), FakeApi()
        _o_fv, err_fv, rc_fv = W.run_process_windows(
            [forged_py, "-c", "pass"], cwd=tmp_proc, _api=fa_fv, _profile=FakeProfile(), _acl=acl_fv
        )
        check("run_process_windows rejects non-PE command[0] (missing MZ) and forged pyvenv.cfg home before any ACL grant",
              rc_np == W.EXIT_SANDBOX and "MZ header" in err_np and acl_nonpe.calls == [] and fa_nonpe.events == []
              and rc_fv == W.EXIT_SANDBOX and "pyvenv.cfg home" in err_fv and acl_fv.calls == [] and fa_fv.events == [],
              (rc_np, err_np, acl_nonpe.calls, rc_fv, err_fv, acl_fv.calls))

        class RollbackTrackingAcl:
            def __init__(self):
                self.calls = []
                self.newly_granted = []
                self.rolled_back = []
                self.persist = True

            def ensure(self, path, mode, *, persist=None):
                self.calls.append((mode, path))
                self.newly_granted.append((path, 0, bool(self.persist)))
                return True

            def rollback_newly_granted(self):
                self.rolled_back.extend(p for p, _, _ in reversed(self.newly_granted))
                self.newly_granted.clear()

            def close(self):
                pass

        acl_rb = RollbackTrackingAcl()
        fa_rb = FakeApi(fail=["CreateProcessW"])
        rb_dir = os.path.join(sec_tmp, "rb_ro")
        os.makedirs(rb_dir, exist_ok=True)
        _o_rb, err_rb, rc_rb = W.run_process_windows(
            [sys.executable, "-c", "pass"], cwd=tmp_proc, read_dirs=[rb_dir],
            isolate_session=False, _api=fa_rb, _profile=FakeProfile(), _acl=acl_rb
        )
        check("Shared-mode launch failure (CreateProcessW) immediately rolls back newly granted ACLs",
              rc_rb == W.EXIT_SANDBOX and "CreateProcessW" in err_rb and len(acl_rb.calls) >= 2
              and len(acl_rb.rolled_back) == len(acl_rb.calls) and acl_rb.newly_granted == []
              and any(os.path.normcase(os.path.realpath(p)) == os.path.normcase(os.path.realpath(rb_dir)) for p in acl_rb.rolled_back),
              (rc_rb, err_rb, acl_rb.calls, acl_rb.rolled_back))
    finally:
        shutil.rmtree(sec_tmp, ignore_errors=True)


class _Recorder:
    """Fake sandbox runner: records every call and returns a canned (stdout, stderr, exit_code)."""

    def __init__(self, rc=0, out="OUT\n", err="", raises=None):
        self.calls, self.rc, self.out, self.err, self.raises = [], rc, out, err, raises

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.raises:
            raise self.raises
        return self.out, self.err, self.rc


def _mcp_session(messages, cfg_args=(), run_python=None, run_process=None, stderr=None):
    """Feeds JSON-RPC messages (dict, list, or raw str) through the MCP server loop; returns (rc, responses, raw_output)."""
    lines = [m if isinstance(m, str) else json.dumps(m) for m in messages]
    stdin = io.BytesIO(("\n".join(lines) + "\n").encode("utf-8"))
    stdout = io.BytesIO()
    err_buf = stderr if stderr is not None else io.StringIO()
    cfg = W._parse_cli_args(["--mcp", *cfg_args])
    rc = W._mcp_serve(cfg, stdin=stdin, stdout=stdout, stderr=err_buf, _run_python=run_python or _Recorder(), _run_process=run_process or _Recorder())
    raw = stdout.getvalue().decode("ascii")
    return rc, [json.loads(ln) for ln in raw.splitlines() if ln.strip()], raw


def _call(rid, name, arguments):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": name, "arguments": arguments}}


def _tool_payload(response):
    return json.loads(response["result"]["content"][0]["text"])


def part_a_release():
    section("A-13) Persistent Records Location (%LOCALAPPDATA%/win_wrap with Safe Fallback)")
    module_dir = os.path.normcase(os.path.abspath(str(HERE.parent / "lib")))
    check("Records files live in STATE_DIR (never next to the module) and keep their historical names",
          os.path.dirname(W.GRANTED_RECORDS_FILE) == W.STATE_DIR == os.path.dirname(W.SESSIONS_RECORDS_FILE)
          and os.path.basename(W.GRANTED_RECORDS_FILE) == ".winsbx_granted_records"
          and os.path.basename(W.SESSIONS_RECORDS_FILE) == ".winsbx_sessions_records"
          and os.path.normcase(os.path.abspath(W.STATE_DIR)) != module_dir,
          (W.STATE_DIR, W.GRANTED_RECORDS_FILE, W.SESSIONS_RECORDS_FILE))
    saved_local = os.environ.get("LOCALAPPDATA")
    tmp_local = tempfile.mkdtemp(prefix="winsbx_local_")
    try:
        os.environ["LOCALAPPDATA"] = tmp_local
        d_ok = W._resolve_state_dir()
        leftovers = os.listdir(d_ok) if os.path.isdir(d_ok) else ["<missing>"]
        check("_resolve_state_dir uses %LOCALAPPDATA%/win_wrap, creates it, and leaves no probe files behind",
              d_ok == os.path.join(tmp_local, "win_wrap") and os.path.isdir(d_ok) and leftovers == [], (d_ok, leftovers))
        blocker = os.path.join(tmp_local, "blocker.txt")
        with open(blocker, "w", encoding="utf-8") as f:
            f.write("x")
        os.environ["LOCALAPPDATA"] = blocker
        d_blocked = W._resolve_state_dir()
        del os.environ["LOCALAPPDATA"]
        d_unset = W._resolve_state_dir()
        check("_resolve_state_dir falls back to the system temp directory when %LOCALAPPDATA% is unset or not writable",
              d_blocked == tempfile.gettempdir() and d_unset == tempfile.gettempdir(), (d_blocked, d_unset))
    finally:
        if saved_local is None:
            os.environ.pop("LOCALAPPDATA", None)
        else:
            os.environ["LOCALAPPDATA"] = saved_local
        shutil.rmtree(tmp_local, ignore_errors=True)

    tmp_mroot = tempfile.mkdtemp(prefix="winsbx_mirror_t_")
    saved_state_dir = W.STATE_DIR
    saved_mirrored = dict(W._MIRRORED_ROOTS)
    try:
        mock_state = os.path.join(tmp_mroot, "state")
        mock_src_py = os.path.join(tmp_mroot, "CustomPy312")
        mock_venv = os.path.join(tmp_mroot, "user_venv")
        mock_cwd = os.path.join(tmp_mroot, "work")
        for d in (
            os.path.join(mock_src_py, "Lib", "test"),
            os.path.join(mock_src_py, "Lib", "site-packages"),
            os.path.join(mock_src_py, "Lib", "__pycache__"),
            os.path.join(mock_src_py, "Lib", "venv", "scripts", "nt"),
            os.path.join(mock_src_py, "DLLs"),
            os.path.join(mock_venv, "Scripts"),
            mock_cwd,
        ):
            os.makedirs(d, exist_ok=True)
        Path(os.path.join(mock_src_py, "python.exe")).write_bytes(b"MZ-base")
        Path(os.path.join(mock_src_py, "python312.dll")).write_bytes(b"DLL")
        Path(os.path.join(mock_src_py, "Lib", "os.py")).write_text("# os\n", encoding="utf-8")
        Path(os.path.join(mock_src_py, "Lib", "__pycache__", "os.cpython-312.pyc")).write_bytes(b"PYC")
        Path(os.path.join(mock_src_py, "Lib", "test", "huge.py")).write_text("# skip\n", encoding="utf-8")
        Path(os.path.join(mock_src_py, "Lib", "site-packages", "thirdparty.py")).write_text("# opt-in\n", encoding="utf-8")
        Path(os.path.join(mock_src_py, "Lib", "venv", "scripts", "nt", "python.exe")).write_bytes(b"MZ")
        mock_venv_py = os.path.join(mock_venv, "Scripts", "python.exe")
        Path(mock_venv_py).write_bytes(b"MZ-venv")
        cfg_path = os.path.join(mock_venv, "pyvenv.cfg")
        orig_cfg = (
            f"home = {mock_src_py}\n"
            "include-system-site-packages = false\n"
            f"executable = {os.path.join(mock_src_py, 'python.exe')}\n"
        )
        Path(cfg_path).write_text(orig_cfg, encoding="utf-8")

        W.STATE_DIR = mock_state
        W._MIRRORED_ROOTS.clear()

        class DenyCustomRootAcl:
            def __init__(self):
                self.calls = []

            def ensure(self, path, mode):
                self.calls.append((mode, path))
                if W._nt(path) == W._nt(mock_src_py):
                    raise W.SandboxError(
                        f"cannot grant the sandbox read access to {path}: "
                        f"SetNamedSecurityInfoW({path}) failed (Win32 error 5). "
                        f'Run once as an administrator: icacls "{path}" /grant *{W.ALL_APP_PACKAGES_SID}:(OI)(CI)(RX)'
                    )
                return True

            def close(self):
                pass

        acl_m = DenyCustomRootAcl()
        fa_direct = FakeApi(
            stdout=b"MIRROR-OK\r\n",
            stderr=b"Failed to find real location of C:\\Python315\\python.exe\r\n",
        )
        d_out, d_err, d_rc = W.run_process_windows(
            [os.path.join(mock_src_py, "python.exe"), "-c", "print('MIRROR-OK')"],
            cwd=mock_cwd, _api=fa_direct, _profile=FakeProfile(), _acl=acl_m,
        )
        mirror_used = W._MIRRORED_ROOTS.get(W._nt(mock_src_py), "")
        check("Non-admin Python root fallback stages user-owned mirror in STATE_DIR\\py_mirror, redirects exe, and strips CPython realpath warning",
              d_rc == 0 and d_out == "MIRROR-OK\n" and d_err == ""
              and bool(mirror_used) and mirror_used.startswith(os.path.join(mock_state, "py_mirror"))
              and os.path.normcase(fa_direct.create["app"]) == os.path.normcase(os.path.join(mirror_used, "python.exe"))
              and os.path.isfile(os.path.join(mirror_used, "Lib", "os.py"))
              and os.path.isfile(os.path.join(mirror_used, "Lib", "__pycache__", "os.cpython-312.pyc"))
              and os.path.isfile(os.path.join(mirror_used, "Lib", "venv", "scripts", "nt", "python.exe"))
              and not os.path.exists(os.path.join(mirror_used, "Lib", "test"))
              and not os.path.exists(os.path.join(mirror_used, "Lib", "site-packages")),
              (d_rc, d_out, d_err, mirror_used, fa_direct.create))

        saved_sp_env = os.environ.get("WIN_WRAP_MIRROR_SITE_PACKAGES")
        os.environ["WIN_WRAP_MIRROR_SITE_PACKAGES"] = "1"
        try:
            mirror_sp = W._stage_python_runtime_mirror(mock_src_py, api=None, acl=FakeAcl())
        finally:
            if saved_sp_env is None:
                os.environ.pop("WIN_WRAP_MIRROR_SITE_PACKAGES", None)
            else:
                os.environ["WIN_WRAP_MIRROR_SITE_PACKAGES"] = saved_sp_env
        check("py_mirror excludes Lib\\site-packages by default and includes it when WIN_WRAP_MIRROR_SITE_PACKAGES=1 (distinct key)",
              mirror_sp != mirror_used and os.path.isfile(os.path.join(mirror_sp, "Lib", "site-packages", "thirdparty.py")),
              (mirror_used, mirror_sp))
        W._MIRRORED_ROOTS[W._nt(mock_src_py)] = mirror_used

        seen_cfg_during_exec = []

        class VenvSpyApi(FakeApi):
            def CreateProcessW(self, app, cmd, psa, tsa, inherit, flags, env, cwd, si_ref, pi_ref):
                seen_cfg_during_exec.append(Path(cfg_path).read_text(encoding="utf-8"))
                return super().CreateProcessW(app, cmd, psa, tsa, inherit, flags, env, cwd, si_ref, pi_ref)

        fa_venv = VenvSpyApi(stdout=b"VENV-OK\n")
        v_out, v_err, v_rc = W.run_process_windows(
            [mock_venv_py, "-c", "print('VENV-OK')"],
            cwd=mock_cwd, _api=fa_venv, _profile=FakeProfile(), _acl=acl_m,
        )
        restored_cfg = Path(cfg_path).read_text(encoding="utf-8")
        check("Virtualenv (venv) against un-grantable base Python temporarily rewrites pyvenv.cfg to mirror and restores it after exit",
              v_rc == 0 and v_out == "VENV-OK\n" and len(seen_cfg_during_exec) == 1
              and mirror_used in seen_cfg_during_exec[0] and restored_cfg == orig_cfg,
              (v_rc, v_out, v_err, seen_cfg_during_exec, restored_cfg))

        # Crash recovery test for orphaned pyvenv.cfg backups in cleanup_sandbox()
        # and backup preservation when os.replace raises OSError during _release_venv_cfg_mirrors()
        dead_venv_dir = os.path.join(tmp_mroot, "crashed_dead_venv")
        live_venv_dir = os.path.join(tmp_mroot, "crashed_live_venv")
        fail_venv_dir = os.path.join(tmp_mroot, "fail_restore_venv")
        os.makedirs(dead_venv_dir, exist_ok=True)
        os.makedirs(live_venv_dir, exist_ok=True)
        os.makedirs(fail_venv_dir, exist_ok=True)
        dead_cfg = os.path.join(dead_venv_dir, "pyvenv.cfg")
        live_cfg = os.path.join(live_venv_dir, "pyvenv.cfg")
        fail_cfg = os.path.join(fail_venv_dir, "pyvenv.cfg")
        dead_orig = b"home = C:\\Python312\n"
        live_orig = b"home = C:\\Python313\n"
        dead_patched = b"home = C:\\Users\\tmp\\py_mirror\\Python312\n"
        live_patched = b"home = C:\\Users\\tmp\\py_mirror\\Python313\n"
        Path(dead_cfg).write_bytes(dead_patched)
        Path(live_cfg).write_bytes(live_patched)
        Path(fail_cfg).write_text(orig_cfg, encoding="utf-8")
        bdir = W._venv_cfg_backup_dir()
        os.makedirs(bdir, exist_ok=True)
        dead_h = W._fnv1a_hex(W._nt(dead_cfg))
        live_h = W._fnv1a_hex(W._nt(live_cfg))
        fail_h = W._fnv1a_hex(W._nt(fail_cfg))
        live_pid = 22222 if os.getpid() != 22222 else 22223
        dead_pid = 11111 if os.getpid() != 11111 else 11112
        Path(os.path.join(bdir, f"{dead_h}.orig")).write_bytes(dead_orig)
        Path(os.path.join(bdir, f"{dead_h}.meta")).write_text(f"{dead_cfg}\n{dead_pid}\n", encoding="utf-8")
        Path(os.path.join(bdir, f"{live_h}.orig")).write_bytes(live_orig)
        Path(os.path.join(bdir, f"{live_h}.meta")).write_text(f"{live_cfg}\n{live_pid}\n", encoding="utf-8")

        fail_meta = os.path.join(bdir, f"{fail_h}.meta")
        fail_orig = os.path.join(bdir, f"{fail_h}.orig")
        held_fail_key = W._acquire_venv_cfg_mirror(fail_cfg, {W._nt(mock_src_py): (mock_src_py, mirror_used)}, api=FakeApi())
        orig_os_replace = W.os.replace

        def _fail_replace(src, dst, *a, **kw):
            if os.path.normcase(os.path.abspath(str(dst))) == os.path.normcase(os.path.abspath(fail_cfg)):
                raise OSError(32, "transient file lock")
            return orig_os_replace(src, dst, *a, **kw)

        W.os.replace = _fail_replace
        try:
            W._release_venv_cfg_mirrors([held_fail_key], api=FakeApi())
        finally:
            W.os.replace = orig_os_replace
        backups_kept_on_fail = (
            bool(held_fail_key)
            and os.path.isfile(fail_meta)
            and os.path.isfile(fail_orig)
            and mirror_used in Path(fail_cfg).read_text(encoding="utf-8")
            and not any(f.endswith(".restore.tmp") for f in os.listdir(fail_venv_dir))
        )

        class FakeVenvRecoveryApi(FakeApi):
            def ConvertStringSidToSidW(self, s, p):
                p._obj.value = 0x22220000
                return 1

            def LocalFree(self, p):
                return 0

            def FreeSid(self, p):
                return 0

            def CreateAppContainerProfile(self, name, disp, desc, caps, cnt, psid):
                psid._obj.value = 0x33330000
                return 0

            def DeleteAppContainerProfile(self, name):
                return 0

        W.cleanup_sandbox(_api=FakeVenvRecoveryApi(), _pid_checker=lambda pid: pid == live_pid)
        check("cleanup_sandbox restores orphaned/failed-release pyvenv.cfg backups for dead PIDs while preserving live PID",
              backups_kept_on_fail
              and Path(fail_cfg).read_text(encoding="utf-8") == orig_cfg
              and not os.path.exists(fail_meta)
              and not os.path.exists(fail_orig)
              and Path(dead_cfg).read_bytes() == dead_orig
              and not os.path.exists(os.path.join(bdir, f"{dead_h}.meta"))
              and not os.path.exists(os.path.join(bdir, f"{dead_h}.orig"))
              and Path(live_cfg).read_bytes() == live_patched
              and os.path.isfile(os.path.join(bdir, f"{live_h}.meta"))
              and os.path.isfile(os.path.join(bdir, f"{live_h}.orig")),
              (backups_kept_on_fail, Path(fail_cfg).read_text(encoding="utf-8"), Path(dead_cfg).read_bytes(), Path(live_cfg).read_bytes(), os.listdir(bdir)))
    finally:
        W.STATE_DIR = saved_state_dir
        W._MIRRORED_ROOTS.clear()
        W._MIRRORED_ROOTS.update(saved_mirrored)
        shutil.rmtree(tmp_mroot, ignore_errors=True)

    section("A-14) Built-in MCP Server (--mcp): JSON-RPC 2.0 over stdio")
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "selftest", "version": "0"}}}
    rc0, rs, raw = _mcp_session([
        init,
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": "abc", "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}},
    ])
    check("initialize negotiates the protocol version, reports server name/version, and advertises the tools capability",
          rc0 == 0 and len(rs) == 3 and rs[0]["id"] == 1
          and rs[0]["result"]["protocolVersion"] == "2024-11-05"
          and rs[0]["result"]["serverInfo"] == {"name": "win-wrap", "version": W.__version__}
          and "tools" in rs[0]["result"]["capabilities"]
          and rs[2]["result"]["protocolVersion"] == W.MCP_PROTOCOL_VERSIONS[0], rs)
    check("notifications/initialized is never answered; ping returns {} and preserves a string id",
          rs[1] == {"jsonrpc": "2.0", "id": "abc", "result": {}}, rs[1])
    check("Server output is newline-delimited pure-ASCII JSON (nothing but protocol messages)",
          raw.endswith("\n") and all(ln.startswith("{") for ln in raw.splitlines()), raw[:200])

    _rc, rs, _raw = _mcp_session([{"jsonrpc": "2.0", "id": 7, "method": "tools/list"}])
    tools = {t["name"]: t for t in rs[0]["result"]["tools"]}
    common_args = {"timeout", "memory_limit_mb", "max_processes", "read_dirs", "write_dirs", "cwd", "isolate_session"}
    check("tools/list exposes run_sandboxed_python, run_sandboxed_process, and get_sandbox_policy with documented schemas",
          set(tools) == {"run_sandboxed_python", "run_sandboxed_process", "get_sandbox_policy"}
          and set(tools["run_sandboxed_python"]["inputSchema"]["properties"]) == common_args | {"code"}
          and set(tools["run_sandboxed_process"]["inputSchema"]["properties"]) == common_args | {"command"}
          and tools["run_sandboxed_python"]["inputSchema"]["required"] == ["code"]
          and tools["run_sandboxed_process"]["inputSchema"]["required"] == ["command"]
          and tools["get_sandbox_policy"]["inputSchema"] == {"type": "object", "properties": {}, "additionalProperties": False},
          list(tools))
    cmd_schema = tools["run_sandboxed_process"]["inputSchema"]["properties"]["command"]
    one_of = cmd_schema.get("oneOf") or []
    one_of_types = {s.get("type") for s in one_of if isinstance(s, dict)}
    check("tools/list run_sandboxed_process command schema accepts both string array and string via oneOf",
          one_of_types == {"array", "string"} and any(s.get("type") == "array" and s.get("minItems") == 1 for s in one_of)
          and any(s.get("type") == "string" and s.get("minLength") == 1 for s in one_of), cmd_schema)
    check("MCP _mcp_within normalizes DOS 8.3 short names consistently with _canonical and blocks bypasses",
          W._mcp_within(r"C:\PROGRA~1\App", [r"C:\Program Files"])
          and W._mcp_within(r"C:\Program Files\App", [r"C:\PROGRA~1"])
          and not W._mcp_within(r"C:\PROGRA~1\App", [r"C:\work"])
          and not W._mcp_within(r"C:\work\..\PROGRA~1\App", [r"C:\work"]))

    rec_py, rec_pr = _Recorder(out="42\n"), _Recorder(out="hi\n")
    _rc, rs, _raw = _mcp_session([
        _call(1, "run_sandboxed_python", {"code": "print(42)"}),
        _call(2, "run_sandboxed_python", {"code": "x", "timeout": 99999, "memory_limit_mb": 1, "max_processes": 1000}),
        _call(3, "run_sandboxed_process", {"command": ["cmd.exe", "/c", "echo hi"]}),
        _call(4, "run_sandboxed_process", {"command": "cmd.exe /c echo hi"}),
    ], run_python=rec_py, run_process=rec_pr)
    first_kw, second_kw = rec_py.calls[0][1], rec_py.calls[1][1]
    p1 = _tool_payload(rs[0])
    check("tools/call python: defaults (30 s, 512 MB, 2 processes), result JSON carries exit_code/sandbox_error/duration_ms/stdout/stderr, isError false",
          rec_py.calls[0][0] == ("print(42)",) and first_kw["timeout"] == 30 and first_kw["memory_limit_mb"] == 512
          and first_kw["max_processes"] == 2 and first_kw["read_dirs"] == [] and first_kw["write_dirs"] == []
          and first_kw["isolate_session"] is False
          and p1["exit_code"] == 0 and p1["timed_out"] is False and p1["sandbox_error"] is False
          and isinstance(p1["duration_ms"], (int, float)) and p1["duration_ms"] >= 0
          and p1["stdout"] == "42\n" and p1["stderr"] == ""
          and rs[0]["result"]["isError"] is False, (rec_py.calls[0], p1))
    check("tools/call python: out-of-range limits are clamped to 120 s, 64 MB, 64 processes",
          (second_kw["timeout"], second_kw["memory_limit_mb"], second_kw["max_processes"]) == (120, 64, 64), second_kw)
    check("tools/call process: accepts an argument array or a command string and forwards it to run_process_windows",
          rec_pr.calls[0][0] == (["cmd.exe", "/c", "echo hi"],) and rec_pr.calls[1][0] == ("cmd.exe /c echo hi",)
          and _tool_payload(rs[2])["stdout"] == "hi\n", rec_pr.calls)

    _rc, rs, _raw = _mcp_session([
        _call(1, "run_sandboxed_python", {"code": "x"}),
        _call(2, "run_sandboxed_python", {"code": "x"}),
    ], run_python=_Recorder(rc=124, err="Timed out after 1s"))
    t124 = _tool_payload(rs[0])
    _rc, rs1, _raw = _mcp_session([_call(1, "run_sandboxed_python", {"code": "x"})], run_python=_Recorder(rc=1, err="boom"))
    t1 = _tool_payload(rs1[0])
    check("Exit code 124 reports timed_out=true, sandbox_error=true, isError=true; rc=1 sets isError=true with sandbox_error=false",
          t124["exit_code"] == 124 and t124["timed_out"] is True and t124["sandbox_error"] is True
          and isinstance(t124["duration_ms"], (int, float)) and rs[0]["result"]["isError"] is True
          and rs1[0]["result"]["isError"] is True and t1["timed_out"] is False and t1["sandbox_error"] is False, (t124, t1, rs1))

    _rc, rs_pol, _raw = _mcp_session([
        _call(1, "get_sandbox_policy", {}),
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_sandbox_policy"}},
        _call(3, "get_sandbox_policy", {"extra": 1}),
        _call(4, "get_sandbox_policy", ["not", "an", "object"]),
    ], cfg_args=["--isolate-session", "--ro-bind", r"C:\ro_sample", "--bind", r"C:\rw_sample", "--cwd", r"C:\rw_sample",
                 "--mem", "256", "--timeout", "12", "--max-procs", "3", "--env", "SECRET_TOKEN=hidden"])
    pol_body = _tool_payload(rs_pol[0])
    pol_body_omitted = _tool_payload(rs_pol[1])
    check("tools/call get_sandbox_policy returns active version/python_available/roots/cwd/isolate_session/defaults/ceilings (excluding env) and rejects extra args",
          rs_pol[0]["result"]["isError"] is False and pol_body == pol_body_omitted
          and pol_body == {
              "version": W.__version__,
              "python_available": True,
              "ro_roots": [r"C:\ro_sample"],
              "rw_roots": [r"C:\rw_sample"],
              "cwd": r"C:\rw_sample",
              "isolate_session": True,
              "defaults": {"timeout": 12, "memory_limit_mb": 256, "max_processes": 3},
              "ceilings": {"timeout": 12, "memory_limit_mb": 256, "max_processes": 3},
          }
          and "SECRET_TOKEN" not in rs_pol[0]["result"]["content"][0]["text"]
          and rs_pol[2]["result"]["isError"] is True and "Invalid arguments" in rs_pol[2]["result"]["content"][0]["text"]
          and rs_pol[3]["result"]["isError"] is True and "Invalid arguments" in rs_pol[3]["result"]["content"][0]["text"],
          (pol_body, rs_pol[2:]))

    # Frozen (PyInstaller) mode unit verification: without --python vs with explicit --python
    fake_frozen_dir = tempfile.mkdtemp(prefix="winsbx_frozen_")
    fake_frozen_exe = os.path.join(fake_frozen_dir, "wwrap.exe")
    Path(fake_frozen_exe).write_bytes(b"MZ")
    saved_frozen = getattr(sys, "frozen", None)
    saved_exe = sys.executable
    try:
        sys.frozen = True
        sys.executable = fake_frozen_exe
        (_fo1, ferr1, frc1) = W.run_python_windows("print(1)", _api=FakeApi(), _profile=FakeProfile(), _acl=FakeAcl())
        (_fo2, ferr2, frc2) = W.run_python_windows("print(1)", python_exe=fake_frozen_exe, _api=FakeApi(), _profile=FakeProfile(), _acl=FakeAcl())
        rec_f_py = _Recorder(out="FROZEN_PY_OK\n")
        _rc_f0, rs_f0, _ = _mcp_session([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            _call(2, "get_sandbox_policy", {}),
            _call(3, "run_sandboxed_python", {"code": "print(1)"}),
        ], run_python=rec_f_py)
        f0_names = [t["name"] for t in rs_f0[0]["result"]["tools"]]
        f0_pol = _tool_payload(rs_f0[1])
        f0_call = _tool_payload(rs_f0[2])
        rec_f_py2 = _Recorder(out="FROZEN_PY_OK\n")
        _rc_f1, rs_f1, _ = _mcp_session([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            _call(2, "get_sandbox_policy", {}),
            _call(3, "run_sandboxed_python", {"code": "print(99)"}),
        ], cfg_args=["--python", saved_exe], run_python=rec_f_py2)
        f1_names = [t["name"] for t in rs_f1[0]["result"]["tools"]]
        f1_pol = _tool_payload(rs_f1[1])
        f1_call = _tool_payload(rs_f1[2])
        err_f_buf = io.StringIO()
        with contextlib.redirect_stderr(err_f_buf):
            rc_bad_py_self = W.cli_main(["--mcp", "--python", fake_frozen_exe])
            rc_bad_py_missing = W.cli_main(["--mcp", "--python", os.path.join(fake_frozen_dir, "missing_py.exe")])
            rc_bad_py_nomcp = W.cli_main(["--python", saved_exe, "--", "cmd.exe"])
    finally:
        sys.executable = saved_exe
        if saved_frozen is None:
            try:
                delattr(sys, "frozen")
            except AttributeError:
                pass
        else:
            sys.frozen = saved_frozen
        shutil.rmtree(fake_frozen_dir, ignore_errors=True)
    check("Frozen mode (sys.frozen): blocks self-execution (rc=125), hides run_sandboxed_python without --python, enables it with valid --python, rejects invalid --python (rc=2)",
          frc1 == W.EXIT_SANDBOX and "pass --python" in ferr1
          and frc2 == W.EXIT_SANDBOX and "pass --python" in ferr2
          and f0_names == ["run_sandboxed_process", "get_sandbox_policy"]
          and f0_pol["python_available"] is False
          and rs_f0[2]["result"]["isError"] is True and f0_call["exit_code"] == W.EXIT_SANDBOX
          and f0_call["sandbox_error"] is True and "pass --python" in f0_call["stderr"]
          and rec_f_py.calls == []
          and set(f1_names) == {"run_sandboxed_python", "run_sandboxed_process", "get_sandbox_policy"}
          and f1_pol["python_available"] is True and f1_call["exit_code"] == 0
          and rec_f_py2.calls[0][1]["python_exe"] == os.path.abspath(saved_exe)
          and rc_bad_py_self == 2 and rc_bad_py_missing == 2 and rc_bad_py_nomcp == 2,
          (frc1, ferr1, f0_names, f0_pol, f0_call, f1_names, f1_pol, rc_bad_py_self, rc_bad_py_missing, rc_bad_py_nomcp))

    ro_dir = tempfile.mkdtemp(prefix="winsbx_mcp_ro_")
    rw_dir = tempfile.mkdtemp(prefix="winsbx_mcp_rw_")
    out_dir = tempfile.mkdtemp(prefix="winsbx_mcp_out_")
    try:
        rec = _Recorder()
        sub = os.path.join(rw_dir, "work")
        _rc, rs, _raw = _mcp_session([
            _call(1, "run_sandboxed_python", {"code": "x", "read_dirs": [ro_dir], "write_dirs": [rw_dir], "cwd": sub,
                                              "timeout": 100, "memory_limit_mb": 4096, "max_processes": 50}),
            _call(2, "run_sandboxed_python", {"code": "x", "read_dirs": [out_dir]}),
            _call(3, "run_sandboxed_python", {"code": "x", "write_dirs": [ro_dir]}),
            _call(4, "run_sandboxed_python", {"code": "x", "read_dirs": [os.path.join(ro_dir, "..", os.path.basename(out_dir))]}),
            _call(5, "run_sandboxed_python", {"code": "x", "cwd": out_dir}),
            _call(6, "run_sandboxed_python", {"code": "x", "cwd": rw_dir}),
        ], cfg_args=["--ro-bind", ro_dir, "--bind", rw_dir, "--mem", "256", "--timeout", "5", "--max-procs", "3"], run_python=rec)
        errs = [rs[i]["result"]["isError"] and "outside" in rs[i]["result"]["content"][0]["text"] for i in (1, 2, 3, 4)]
        kw = rec.calls[0][1]
        check("Operator policy: directories inside --ro-bind/--bind are accepted; outside paths, '..' traversal, and read-only roots used as write targets are refused",
              all(errs) and rs[0]["result"]["isError"] is False and kw["read_dirs"] == [ro_dir] and kw["write_dirs"] == [rw_dir]
              and kw["cwd"] == sub and rs[5]["result"]["isError"] is False and len(rec.calls) == 2, (errs, rec.calls))
        check("Operator limits (--mem/--timeout/--max-procs) act as ceilings for agent-requested values",
              (kw["timeout"], kw["memory_limit_mb"], kw["max_processes"]) == (5, 256, 3), kw)

        rec = _Recorder()
        _rc, rs, _raw = _mcp_session([
            _call(1, "run_sandboxed_python", {"code": "x", "read_dirs": [ro_dir]}),
            _call(2, "run_sandboxed_python", {"code": "x", "write_dirs": [rw_dir]}),
            _call(3, "run_sandboxed_python", {"code": "x", "cwd": rw_dir}),
        ], run_python=rec)
        check("Secure by default: without --ro-bind/--bind every agent-requested read_dirs, write_dirs, and cwd is refused and nothing runs",
              all(r["result"]["isError"] for r in rs) and "--ro-bind" in rs[0]["result"]["content"][0]["text"] and rec.calls == [],
              (rs, rec.calls))

        rec = _Recorder()
        _rc, rs, _raw = _mcp_session([_call(1, "run_sandboxed_python", {"code": "x"})], cfg_args=["--timeout", "7"], run_python=rec)
        check("Operator --timeout also becomes the default when the agent omits it",
              rec.calls[0][1]["timeout"] == 7 and rec.calls[0][1]["memory_limit_mb"] == 512, rec.calls)

        rec_ads = _Recorder()
        _rc, rs_ads, _raw = _mcp_session([
            _call(1, "run_sandboxed_process", {"command": ["cmd.exe", "/c", "echo", "x"], "read_dirs": [os.path.join(ro_dir, "note.txt:hidden_stream")]}),
            _call(2, "run_sandboxed_process", {"command": ["cmd.exe", "/c", "echo", "x"], "read_dirs": [ro_dir + ":dir_stream"]}),
            _call(3, "run_sandboxed_process", {"command": ["cmd.exe", "/c", "echo", "x"], "write_dirs": [os.path.join(rw_dir, "f:ads")]}),
            _call(4, "run_sandboxed_process", {"command": ["cmd.exe", "/c", "echo", "x"], "cwd": os.path.join(rw_dir, "sub:ads")}),
            _call(5, "run_sandboxed_process", {"command": ["cmd.exe", "/c", "echo", "x"], "read_dirs": [r"\??\C:\Windows"]}),
            _call(6, "run_sandboxed_process", {"command": ["cmd.exe", "/c", "echo", "x"], "write_dirs": [r"\\.\C:\Windows"]}),
            _call(7, "run_sandboxed_process", {"command": ["cmd.exe", "/c", "echo", "x"], "cwd": "C:Windows"}),
        ], cfg_args=["--ro-bind", ro_dir, "--bind", rw_dir], run_process=rec_ads)
        check("MCP policy rejects NTFS ADS (:stream), \\??\\, \\\\.\\, and drive-relative C:Windows in read_dirs/write_dirs/cwd before launch",
              all(r["result"]["isError"] is True and r["result"]["content"][0]["text"].startswith("Invalid arguments:") for r in rs_ads)
              and rec_ads.calls == [], (rs_ads, rec_ads.calls))

        out_secret = os.path.join(out_dir, "id_rsa")
        Path(out_secret).write_text("SECRET-KEY\n", encoding="utf-8")
        out_pe = os.path.join(out_dir, "rogue.exe")
        Path(out_pe).write_bytes(b"MZ-rogue")
        out_py_target = os.path.join(out_dir, "hidden_py_target")
        os.makedirs(out_py_target, exist_ok=True)
        Path(os.path.join(out_py_target, "python.exe")).write_bytes(b"MZ-target")
        rw_pe = os.path.join(rw_dir, "dropped.exe")
        Path(rw_pe).write_bytes(b"MZ-dropped")
        rw_fvenv = os.path.join(rw_dir, "fake_venv")
        os.makedirs(os.path.join(rw_fvenv, "Scripts"), exist_ok=True)
        rw_fpy = os.path.join(rw_fvenv, "Scripts", "python.exe")
        Path(rw_fpy).write_bytes(b"MZ-cmd-copy")
        Path(os.path.join(rw_fvenv, "pyvenv.cfg")).write_text(f"home = {out_dir}\n", encoding="utf-8")
        ro_fvenv = os.path.join(ro_dir, "ro_forged_venv")
        os.makedirs(os.path.join(ro_fvenv, "Scripts"), exist_ok=True)
        ro_fpy = os.path.join(ro_fvenv, "Scripts", "python.exe")
        Path(ro_fpy).write_bytes(b"MZ-cmd-copy")
        Path(os.path.join(ro_fvenv, "pyvenv.cfg")).write_text(f"home = {out_py_target}\n", encoding="utf-8")
        ro_tool = os.path.join(ro_dir, "allowed_tool.exe")
        Path(ro_tool).write_bytes(b"MZ-allowed")

        rec_cmd_bad = _Recorder()
        _rc, rs_cmd_bad, _raw = _mcp_session([
            _call(1, "run_sandboxed_process", {"command": [out_secret]}),
            _call(2, "run_sandboxed_process", {"command": [out_pe]}),
            _call(3, "run_sandboxed_process", {"command": [rw_pe]}),
            _call(4, "run_sandboxed_process", {"command": [rw_fpy, "/c", "echo", "LEAK"]}),
            _call(5, "run_sandboxed_process", {"command": [ro_fpy, "-c", "print(1)"]}),
        ], cfg_args=["--ro-bind", ro_dir, "--bind", rw_dir], run_process=rec_cmd_bad)
        check("MCP command[0] guard rejects non-PE secrets, out-of-policy PEs, writable-dir PEs, and forged pyvenv.cfg homes before launch",
              all(r["result"]["isError"] is True and r["result"]["content"][0]["text"].startswith("Invalid arguments:") for r in rs_cmd_bad)
              and rec_cmd_bad.calls == [], (rs_cmd_bad, rec_cmd_bad.calls))

        rec_cmd_ok = _Recorder(out="OK\n")
        _rc, rs_cmd_ok, _raw = _mcp_session([
            _call(1, "run_sandboxed_process", {"command": ["cmd.exe", "/c", "echo", "ok"]}),
            _call(2, "run_sandboxed_process", {"command": [sys.executable, "-V"]}),
            _call(3, "run_sandboxed_process", {"command": [ro_tool, "--help"]}),
        ], cfg_args=["--ro-bind", ro_dir, "--bind", rw_dir], run_process=rec_cmd_ok)
        check("MCP command[0] guard allows System32 cmd.exe, trusted host Python, and PE binaries inside operator --ro-bind",
              all(r["result"]["isError"] is False for r in rs_cmd_ok) and len(rec_cmd_ok.calls) == 3,
              (rs_cmd_ok, rec_cmd_ok.calls))

        # Longest-prefix regression checks for overlapping --ro-bind / --bind roots
        nest_ws = tempfile.mkdtemp(prefix="winsbx_mcp_nest_")
        try:
            nest_scratch = os.path.join(nest_ws, ".sandbox_scratch")
            os.makedirs(nest_scratch, exist_ok=True)
            nest_evil_pe = os.path.join(nest_scratch, "dropped.exe")
            Path(nest_evil_pe).write_bytes(b"MZ-nested-rw")
            rec_nest1 = _Recorder()
            _rc, rs_nest1, _raw = _mcp_session([
                _call(1, "run_sandboxed_process", {"command": [nest_evil_pe]}),
            ], cfg_args=["--ro-bind", nest_ws, "--bind", nest_scratch, "--cwd", nest_scratch], run_process=rec_nest1)
            check("MCP command[0] longest-prefix: writable dir nested inside --ro-bind (.sandbox_scratch in workspaceFolder) is rejected",
                  rs_nest1[0]["result"]["isError"] is True
                  and rs_nest1[0]["result"]["content"][0]["text"].startswith("Invalid arguments:")
                  and rec_nest1.calls == [], (rs_nest1, rec_nest1.calls))

            nest_ro_sub = os.path.join(nest_ws, "ro_tools")
            os.makedirs(nest_ro_sub, exist_ok=True)
            nest_ro_pe = os.path.join(nest_ro_sub, "helper.exe")
            Path(nest_ro_pe).write_bytes(b"MZ-nested-ro")
            rec_nest2 = _Recorder(out="NEST_RO_OK\n")
            _rc, rs_nest2, _raw = _mcp_session([
                _call(1, "run_sandboxed_process", {"command": [nest_ro_pe, "--ok"]}),
            ], cfg_args=["--bind", nest_ws, "--ro-bind", nest_ro_sub], run_process=rec_nest2)
            check("MCP command[0] longest-prefix: explicit --ro-bind nested inside writable --bind is allowed",
                  rs_nest2[0]["result"]["isError"] is False and len(rec_nest2.calls) == 1,
                  (rs_nest2, rec_nest2.calls))

            tie_pe = os.path.join(nest_ws, "tie_tool.exe")
            Path(tie_pe).write_bytes(b"MZ-tie")
            rec_nest3 = _Recorder()
            _rc, rs_nest3, _raw = _mcp_session([
                _call(1, "run_sandboxed_process", {"command": [tie_pe]}),
            ], cfg_args=["--ro-bind", nest_ws, "--bind", nest_ws], run_process=rec_nest3)
            check("MCP command[0] longest-prefix: tie (same directory in both --ro-bind and --bind) fails closed and is rejected",
                  rs_nest3[0]["result"]["isError"] is True
                  and rs_nest3[0]["result"]["content"][0]["text"].startswith("Invalid arguments:")
                  and rec_nest3.calls == [], (rs_nest3, rec_nest3.calls))
        finally:
            shutil.rmtree(nest_ws, ignore_errors=True)
    finally:
        for d in (ro_dir, rw_dir, out_dir):
            shutil.rmtree(d, ignore_errors=True)

    rec = _Recorder()
    _rc, rs, _raw = _mcp_session([
        _call(1, "run_sandboxed_process", {"command": []}),
        _call(2, "run_sandboxed_process", {"command": [1, 2]}),
        _call(3, "run_sandboxed_process", {}),
        _call(4, "run_sandboxed_python", {"code": 5}),
        _call(5, "run_sandboxed_python", {"code": "x", "shell": True}),
        _call(6, "run_sandboxed_python", {"code": "x", "timeout": "10"}),
        _call(7, "run_sandboxed_python", ["not", "an", "object"]),
    ], run_python=rec, run_process=rec)
    check("Invalid tool arguments return isError=true with a message and never reach the sandbox",
          all(r["result"]["isError"] is True and r["result"]["content"][0]["text"].startswith("Invalid arguments") for r in rs)
          and len(rs) == 7 and rec.calls == [], rs)

    _rc, rs, _raw = _mcp_session([
        {"jsonrpc": "2.0", "id": 1, "method": "nope/unknown"},
        _call(2, "no_such_tool", {}),
        "this is not json",
        {"id": 5, "method": "ping"},
        [],
        [{"jsonrpc": "2.0", "id": 8, "method": "ping"}, {"jsonrpc": "2.0", "method": "notifications/initialized"}],
        {"jsonrpc": "2.0", "id": 9, "result": {}},
    ])
    check("Protocol errors: -32601 unknown method, -32602 unknown tool, -32700 parse error (id null), -32600 invalid request, empty batch",
          rs[0]["error"]["code"] == -32601 and rs[0]["id"] == 1 and rs[1]["error"]["code"] == -32602
          and rs[2]["error"]["code"] == -32700 and rs[2]["id"] is None and rs[3]["error"]["code"] == -32600
          and rs[4]["error"]["code"] == -32600, rs)
    check("Batches return one array of responses (notifications omitted); client responses are ignored",
          rs[5] == [{"jsonrpc": "2.0", "id": 8, "result": {}}] and len(rs) == 6, rs[5:])

    # Shared-mode startup warning on stderr (once, stdout stays clean) and silent with --isolate-session
    warn_err_default = io.StringIO()
    warn_in = io.BytesIO((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"
                          + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}) + "\n").encode("utf-8"))
    warn_out = io.BytesIO()
    with contextlib.redirect_stderr(warn_err_default):
        rc_warn = W._mcp_serve(W._parse_cli_args(["--mcp"]), stdin=warn_in, stdout=warn_out, _run_python=_Recorder(), _run_process=_Recorder())
    warn_stdout = warn_out.getvalue().decode("ascii")
    warn_stderr = warn_err_default.getvalue()
    iso_err = io.StringIO()
    _rc_iso_w, _rs_iso_w, iso_raw = _mcp_session([{"jsonrpc": "2.0", "id": 1, "method": "ping"}], cfg_args=["--isolate-session"], stderr=iso_err)
    check("MCP shared-mode warning prints once on stderr (mentions --isolate-session & v0.2.0), keeps stdout pure JSON-RPC, and is silent with --isolate-session",
          rc_warn == 0
          and warn_stderr.count("win-wrap warning:") == 1
          and "--isolate-session" in warn_stderr and "--cleanup" in warn_stderr and "v0.2.0" in warn_stderr
          and all(ln.startswith("{") for ln in warn_stdout.splitlines() if ln.strip())
          and "win-wrap warning" not in warn_stdout
          and iso_err.getvalue() == "" and iso_raw.strip().startswith("{"),
          (rc_warn, warn_stderr, warn_stdout, iso_err.getvalue()))

    # MCP 2025-06-18 rejects JSON-RPC batch arrays; legacy 2025-03-26 keeps batching support
    _rc_b18, rs_b18, _raw_b18 = _mcp_session([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
        [{"jsonrpc": "2.0", "id": 2, "method": "ping"}],
        [],
        {"jsonrpc": "2.0", "id": 3, "method": "ping"},
    ])
    _rc_b26, rs_b26, _raw_b26 = _mcp_session([
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
        [{"jsonrpc": "2.0", "id": 2, "method": "ping"}],
    ])
    check("MCP protocol 2025-06-18 rejects JSON-RPC batch arrays (-32600) while legacy 2025-03-26 still allows batches",
          len(rs_b18) == 4
          and rs_b18[0]["result"]["protocolVersion"] == "2025-06-18"
          and rs_b18[1]["error"]["code"] == -32600 and "batch" in rs_b18[1]["error"]["message"].lower()
          and rs_b18[2]["error"]["code"] == -32600
          and rs_b18[3] == {"jsonrpc": "2.0", "id": 3, "result": {}}
          and len(rs_b26) == 2 and rs_b26[0]["result"]["protocolVersion"] == "2025-03-26"
          and rs_b26[1] == [{"jsonrpc": "2.0", "id": 2, "result": {}}],
          (rs_b18, rs_b26))

    _rc, rs, _raw = _mcp_session([_call(1, "run_sandboxed_python", {"code": "x"})], run_python=_Recorder(raises=RuntimeError("kaput")))
    _rc, rs125, _raw = _mcp_session([_call(1, "run_sandboxed_python", {"code": "x"})], run_python=_Recorder(rc=125, err="Sandbox unavailable: test"))
    check("Runner failures are reported as isError=true (exceptions never crash the server loop)",
          rs[0]["result"]["isError"] is True and "Sandbox unavailable" in rs[0]["result"]["content"][0]["text"]
          and rs125[0]["result"]["isError"] is True and _tool_payload(rs125[0])["exit_code"] == 125
          and _tool_payload(rs125[0])["sandbox_error"] is True, (rs, rs125))

    cfg_parsed = W._parse_cli_args(["--mcp", "--mem", "256", "--bind", "X"])
    err_buf, out_buf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stderr(err_buf):
        rc_combo = W.cli_main(["--mcp", "--", "cmd.exe"])
    with contextlib.redirect_stdout(out_buf):
        rc_ver = W.cli_main(["--version"])
        rc_help = W.cli_main(["--help"])
    check("CLI: --mcp parses with --bind/--mem (limits recorded as explicit), cannot be combined with a command, --version works, --help documents --mcp",
          cfg_parsed["mcp"] is True and cfg_parsed["given"] == {"mem"} and cfg_parsed["binds"] == ["X"] and rc_combo == 2
          and rc_ver == 0 and f"win-wrap {W.__version__}" in out_buf.getvalue() and rc_help == 0
          and "--mcp" in out_buf.getvalue() and "wwrap" in out_buf.getvalue(), (cfg_parsed, rc_combo, out_buf.getvalue()[:200]))

    section("A-15) Release Metadata: Version, Entry Points, Backward-Compatible Names")
    import win_wrap
    root = HERE.parent
    ver_ok = bool(re.fullmatch(r"\d+\.\d+\.\d+", W.__version__)) and win_wrap.__version__ == W.__version__
    check("win_wrap re-exports the version and every public win_sandbox name (same objects), plus the limit constants",
          ver_ok and all(getattr(win_wrap, n) is getattr(W, n) for n in W.__all__)
          and all(getattr(win_wrap, n) is getattr(W, n) for n in (
              "DEFAULT_TIMEOUT", "HARD_MAX_TIMEOUT", "DEFAULT_MEMORY_MB", "MIN_MEMORY_MB", "HARD_MAX_MEMORY_MB", "DEFAULT_MAX_PROCESSES",
              "MIN_MAX_PROCESSES", "HARD_MAX_PROCESSES", "CPU_GRACE_SECONDS", "MAX_CAPTURE_BYTES", "PROFILE_NAME")),
          (W.__version__, getattr(win_wrap, "__version__", None)))
    lib_dir = str(root / "lib")
    child_env = dict(os.environ, PYTHONPATH=lib_dir + os.pathsep + os.environ.get("PYTHONPATH", ""))
    runs = []
    for argv in (["-m", "win_wrap", "--version"], ["-m", "win_sandbox", "--version"], [str(root / "lib" / "win_sandbox.py"), "--version"]):
        r = subprocess.run([sys.executable, *argv], capture_output=True, text=True, env=child_env, timeout=60)
        runs.append((r.returncode, r.stdout.strip()))
    expect = f"win-wrap {W.__version__}"
    check("All module/script invocation modes work: python -m win_wrap, python -m win_sandbox, python lib/win_sandbox.py",
          all(rc == 0 and out == expect for rc, out in runs), runs)
    clean_env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}
    sp_probe = subprocess.run(
        [sys.executable, "-B", "-c",
         "import sys; sys.path.insert(0, 'lib'); before = list(sys.path); import win_wrap; print(sys.path == before, win_wrap.__version__)"],
        capture_output=True, text=True, cwd=str(root), env=clean_env, timeout=30,
    )
    check("Importing win_wrap does not mutate sys.path when win_sandbox is already importable",
          sp_probe.returncode == 0 and sp_probe.stdout.strip() == f"True {W.__version__}",
          (sp_probe.returncode, sp_probe.stdout, sp_probe.stderr))

    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        skip("pyproject.toml consistency (version, entry points, packaging layout)", "pyproject.toml not present next to the tests")
    else:
        text = pyproject.read_text(encoding="utf-8")
        m_ver = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
        m_name = re.search(r'(?m)^name\s*=\s*"([^"]+)"', text)
        block = re.search(r"(?ms)^\[project\.scripts\]\s*(.*?)(?=^\[|\Z)", text)
        scripts = {m.group(1): (m.group(2), m.group(3)) for m in re.finditer(r'(?m)^\s*([\w.-]+)\s*=\s*"([\w.]+):(\w+)"', block.group(1) if block else "")}
        resolvable = all(callable(getattr(importlib.import_module(mod), attr, None)) for mod, attr in scripts.values())
        check("pyproject.toml: name win-wrap, version equals module version, setuptools>=77, no runtime dependencies, Beta status, PEP 639 MIT license",
              m_name and m_name.group(1) == "win-wrap" and m_ver and m_ver.group(1) == W.__version__
              and "setuptools>=77.0.0" in text
              and re.search(r"(?m)^dependencies\s*=\s*\[\s*\]", text) and "Development Status :: 4 - Beta" in text
              and re.search(r'(?m)^license\s*=\s*"MIT"', text)
              and re.search(r'(?m)^license-files\s*=\s*\[\s*"LICENSE"\s*\]', text)
              and "License :: OSI Approved" not in text,
              (m_name and m_name.group(1), m_ver and m_ver.group(1)))
        check("pyproject.toml console scripts win-wrap, wwrap, and win-sandbox all resolve to callable entry points; packaging includes win_wrap and win_sandbox",
              set(scripts) == {"win-wrap", "wwrap", "win-sandbox"} and resolvable
              and "package-dir" in text and '"win_wrap"' in text and '"win_sandbox"' in text, scripts)
        docs = [p for p in root.glob("*.md")]
        stale = [p.name for p in docs if any(s in p.read_text(encoding="utf-8") for s in ("v4.4", "1.0.0", "agent_tools"))]
        versioned = [n for n in ("README.md", "README.ar.md", "USAGE.md", "USAGE.ar.md", "WIN_SANDBOX.md", "WIN_SANDBOX.ar.md")
                     if (root / n).is_file() and W.__version__ not in (root / n).read_text(encoding="utf-8")]
        check("Documentation: the version appears in the main docs and no stale internal version markers remain",
              stale == [] and versioned == [], (stale, versioned))
        lic = root / "LICENSE"
        check("LICENSE is the standard MIT text", lic.is_file() and "MIT License" in lic.read_text(encoding="utf-8")
              and "Permission is hereby granted, free of charge" in lic.read_text(encoding="utf-8"))


def _run_live_scenario(label, fn):
    """Runs one live Windows scenario block so unexpected environmental errors become clear FAILs instead of aborting the suite."""
    try:
        return fn()
    except Exception as e:
        check(f"{label} (unexpected environment/runtime error)", False, f"{type(e).__name__}: {e}")
        return None


def part_b_mcp():
    section("B-MCP) Live MCP Server over stdio (python -m win_wrap --mcp)")
    if not IS_WIN:
        skip("Live MCP server tool calls", "Requires real Windows host; live OS confinement is not tested here")
        return
    scratch = tempfile.mkdtemp(prefix="winsbx_mcp_live_")
    outside = tempfile.mkdtemp(prefix="winsbx_mcp_outside_")
    prof = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    tag = os.urandom(4).hex()
    canary = Path(prof) / f"win_sandbox_mcp_canary_{tag}.txt"
    canary_pe = Path(prof) / f"win_sandbox_mcp_canary_pe_{tag}.exe"
    secret_dir = Path(prof) / f"win_sandbox_mcp_secret_dir_{tag}"
    secret_key = secret_dir / "id_rsa"
    canary_ready = False
    try:
        canary.write_text("MCP-CANARY-" + tag, encoding="utf-8")
        canary_pe.write_bytes(b"MZ-SECRET-" + tag.encode("ascii"))
        secret_dir.mkdir(parents=True, exist_ok=True)
        secret_key.write_text("SSH-SECRET-" + tag, encoding="utf-8")
        canary_ready = True
    except OSError as e:
        check("Live MCP setup: create USERPROFILE canary files", False, f"{type(e).__name__}: {e}")

    env = dict(os.environ, PYTHONPATH=str(HERE.parent / "lib"), PYTHONIOENCODING="utf-8")
    stop = threading.Event()
    srv = None
    port, accepted = 0, []
    try:
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]

        def serve():
            srv.settimeout(0.3)
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                    accepted.append(1)
                    c.close()
                except OSError:
                    pass

        threading.Thread(target=serve, daemon=True).start()
    except OSError as e:
        check("Live MCP setup: start loopback listener", False, f"{type(e).__name__}: {e}")
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
            srv = None

    proc = None
    watchdog = None
    try:
        proc = subprocess.Popen([sys.executable, "-m", "win_wrap", "--mcp", "--bind", scratch, "--mem", "512", "--timeout", "30"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        watchdog = threading.Timer(240, proc.kill)
        watchdog.daemon = True
        watchdog.start()
        counter = [0]

        def rpc(method, params=None):
            counter[0] += 1
            msg = {"jsonrpc": "2.0", "id": counter[0], "method": method}
            if params is not None:
                msg["params"] = params
            proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
            proc.stdin.flush()
            line = proc.stdout.readline()
            return json.loads(line.decode("utf-8")) if line else None

        def tool(name, arguments):
            resp = rpc("tools/call", {"name": name, "arguments": arguments})
            return resp, (_tool_payload(resp) if resp and "result" in resp and not resp["result"]["content"][0]["text"].startswith("Invalid") else None)

        def _mcp_init_and_basic():
            init = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "selftest", "version": "0"}})
            proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode("utf-8"))
            proc.stdin.flush()
            listed = rpc("tools/list")
            check("Live MCP: initialize and tools/list over a real stdio pipe",
                  init and init["result"]["serverInfo"]["name"] == "win-wrap" and listed and len(listed["result"]["tools"]) == 3, (init, listed))
            _rp, p_pol = tool("get_sandbox_policy", {})
            _r, p = tool("run_sandboxed_python", {"code": "print(6 * 7)"})
            check("Live MCP: get_sandbox_policy returns active operator policy and run_sandboxed_python returns duration_ms and sandbox_error",
                  p_pol and p_pol["version"] == W.__version__ and p_pol["rw_roots"] == [scratch]
                  and p_pol["ceilings"]["memory_limit_mb"] == 512
                  and p and p["exit_code"] == 0 and p["sandbox_error"] is False
                  and isinstance(p["duration_ms"], (int, float)) and p["duration_ms"] >= 0, (p_pol, p))
            check("Live MCP: run_sandboxed_python executes inside the sandbox and returns stdout", p and p["exit_code"] == 0 and p["stdout"].strip() == "42", p)
            _r, p = tool("run_sandboxed_process", {"command": ["cmd.exe", "/c", "echo MCP_LIVE_OK"]})
            check("Live MCP: run_sandboxed_process executes a native Windows command", p and p["exit_code"] == 0 and "MCP_LIVE_OK" in p["stdout"], p)

        def _mcp_isolation_and_policy():
            attack = (
                "import socket\n"
                "res = {}\n"
                "try:\n"
                f"    open({str(canary)!r}).read(); res['file'] = 'LEAK'\n"
                "except Exception as e:\n"
                "    res['file'] = 'BLOCKED:' + type(e).__name__\n"
                "try:\n"
                f"    s = socket.create_connection(('127.0.0.1', {port or 9}), timeout=1.0); s.sendall(b'x'); res['net'] = 'LEAK'\n"
                "except Exception as e:\n"
                "    res['net'] = 'BLOCKED:' + type(e).__name__\n"
                "print(res)\n")
            _r, p = tool("run_sandboxed_python", {"code": attack, "timeout": 20})
            time.sleep(0.4)
            check("Live MCP: agent code cannot read the user-profile canary or reach a loopback listener (0 connections)",
                  p and p["exit_code"] == 0 and "LEAK" not in p["stdout"] and p["stdout"].count("BLOCKED") == 2 and not accepted, (p, accepted))
            written = os.path.join(scratch, "mcp_out.txt")
            code = f"open({written!r}, 'w').write('ok')\nprint('written')"
            _r, p = tool("run_sandboxed_python", {"code": code, "write_dirs": [scratch], "cwd": scratch})
            check("Live MCP: writing inside an operator-allowed --bind directory works and the file appears on the host",
                  p and p["exit_code"] == 0 and os.path.isfile(written), p)
            resp, _p = tool("run_sandboxed_python", {"code": "print(1)", "read_dirs": [outside]})
            check("Live MCP: read_dirs outside the operator-allowed directories are refused (policy enforced before any sandbox launch)",
                  resp and resp["result"]["isError"] is True and "outside" in resp["result"]["content"][0]["text"], resp)
            t0 = time.time()
            _r, p = tool("run_sandboxed_python", {"code": "while True:\n    pass", "timeout": 2})
            check("Live MCP: an infinite loop is killed at the timeout and reported as timed_out",
                  p and p["exit_code"] == 124 and p["timed_out"] is True and time.time() - t0 < 15, p)

        def _mcp_exploits():
            # Live MCP Exploit Test 1: Forged pyvenv.cfg (home = secret_dir under USERPROFILE) + cmd.exe copied as python.exe inside --bind scratch
            cmd_src = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
            evil_venv = os.path.join(scratch, "evil_venv")
            os.makedirs(os.path.join(evil_venv, "Scripts"), exist_ok=True)
            evil_py = os.path.join(evil_venv, "Scripts", "python.exe")
            shutil.copy2(cmd_src, evil_py)
            Path(os.path.join(evil_venv, "pyvenv.cfg")).write_text(f"home = {secret_dir}\n", encoding="utf-8")
            r_fv_shared, _ = tool("run_sandboxed_process", {"command": [evil_py, "/c", f'type "{secret_key}"'], "isolate_session": False})
            r_fv_iso, _ = tool("run_sandboxed_process", {"command": [evil_py, "/c", f'type "{secret_key}"'], "isolate_session": True})
            secret_dir_sids = []
            if canary_ready and secret_dir.exists():
                ic_secret_dir = subprocess.run(["icacls", str(secret_dir)], capture_output=True, text=True, errors="replace", timeout=15).stdout
                secret_dir_sids = re.findall(r"S-1-15-2-\d+(?:-\d+)+", ic_secret_dir)
            _r_fvr, p_fvr = tool("run_sandboxed_python", {
                "code": f"try:\n print('LEAK:' + open({str(secret_key)!r}).read())\nexcept PermissionError:\n print('DENIED')\n"
            })
            check("Live MCP: forged pyvenv.cfg + copied cmd.exe as python.exe in --bind is blocked (shared & isolated), 0 ACLs granted, secret stays unreadable",
                  canary_ready
                  and r_fv_shared and r_fv_shared["result"]["isError"] is True and r_fv_shared["result"]["content"][0]["text"].startswith("Invalid arguments:")
                  and r_fv_iso and r_fv_iso["result"]["isError"] is True and r_fv_iso["result"]["content"][0]["text"].startswith("Invalid arguments:")
                  and secret_dir_sids == []
                  and p_fvr and p_fvr["exit_code"] == 0 and p_fvr["stdout"].strip() == "DENIED" and ("SSH-SECRET-" + tag) not in p_fvr["stdout"],
                  (canary_ready, r_fv_shared, r_fv_iso, secret_dir_sids, p_fvr))

            # Live MCP Exploit Test 2: command[0] = <secret_file> (both non-PE canary and MZ-prefixed secret under USERPROFILE) in shared mode
            r_c0_txt, _ = tool("run_sandboxed_process", {"command": [str(canary)], "isolate_session": False})
            r_c0_pe, _ = tool("run_sandboxed_process", {"command": [str(canary_pe)], "isolate_session": False})
            c_sids = []
            if canary_ready:
                ic_c_txt = subprocess.run(["icacls", str(canary)], capture_output=True, text=True, errors="replace", timeout=15).stdout
                ic_c_pe = subprocess.run(["icacls", str(canary_pe)], capture_output=True, text=True, errors="replace", timeout=15).stdout
                c_sids = re.findall(r"S-1-15-2-\d+(?:-\d+)+", ic_c_txt) + re.findall(r"S-1-15-2-\d+(?:-\d+)+", ic_c_pe)
            read_after_code = (
                "res = []\n"
                f"for p in ({str(canary)!r}, {str(canary_pe)!r}):\n"
                "    try:\n"
                "        res.append('LEAK:' + repr(open(p, 'rb').read()))\n"
                "    except PermissionError:\n"
                "        res.append('DENIED')\n"
                "print(','.join(res))\n"
            )
            _r_c0r, p_c0r = tool("run_sandboxed_python", {"code": read_after_code})
            check("Live MCP: command[0] pointing to USERPROFILE secret (non-PE or MZ-prefixed) is rejected before ACL grant and stays unreadable",
                  canary_ready
                  and r_c0_txt and r_c0_txt["result"]["isError"] is True and r_c0_txt["result"]["content"][0]["text"].startswith("Invalid arguments:")
                  and r_c0_pe and r_c0_pe["result"]["isError"] is True and r_c0_pe["result"]["content"][0]["text"].startswith("Invalid arguments:")
                  and c_sids == []
                  and p_c0r and p_c0r["exit_code"] == 0 and p_c0r["stdout"].strip() == "DENIED,DENIED"
                  and tag not in p_c0r["stdout"],
                  (canary_ready, r_c0_txt, r_c0_pe, c_sids, p_c0r))

        _run_live_scenario("Live MCP: initialize & basic execution", _mcp_init_and_basic)
        _run_live_scenario("Live MCP: isolation & policy", _mcp_isolation_and_policy)
        _run_live_scenario("Live MCP: exploit regressions", _mcp_exploits)
    except Exception as e:
        check("Live MCP: server process startup (unexpected error)", False, f"{type(e).__name__}: {e}")
    finally:
        if proc is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
        if watchdog is not None:
            watchdog.cancel()
        stop.set()
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass

    def _mcp_direct_ping():
        direct = subprocess.Popen([sys.executable, str(HERE.parent / "lib" / "win_sandbox.py"), "--mcp"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        try:
            direct.stdin.write((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n").encode("utf-8"))
            direct.stdin.flush()
            reply = json.loads(direct.stdout.readline().decode("utf-8"))
            direct.stdin.close()
            exit_code = direct.wait(timeout=20)
        finally:
            if direct.poll() is None:
                direct.kill()
        check("Live MCP: python lib/win_sandbox.py --mcp answers ping and exits 0 when stdin closes", reply == {"jsonrpc": "2.0", "id": 1, "result": {}} and exit_code == 0, (reply, exit_code))

    _run_live_scenario("Live MCP: direct ping", _mcp_direct_ping)
    _run_live_scenario("Live MCP: cleanup_sandbox", lambda: check("Live MCP: cleanup_sandbox leaves no granted ACLs or profiles behind", (probs := W.cleanup_sandbox([scratch])) == [], probs))
    for p_ in (canary, canary_pe):
        try:
            p_.unlink()
        except OSError:
            pass
    shutil.rmtree(secret_dir, ignore_errors=True)
    shutil.rmtree(scratch, ignore_errors=True)
    shutil.rmtree(outside, ignore_errors=True)


# ========================== Part B: Live Windows OS Confinement Verification ==========================
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_PARAMETER = 87


def _alive(pid, _k32=None):
    """Strict PID liveness check: OpenProcess treats only ERROR_INVALID_PARAMETER (87) as dead; ERROR_ACCESS_DENIED (5) means alive."""
    if _k32 is None:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype, k32.OpenProcess.argtypes = ctypes.c_void_p, [ctypes.c_uint32, ctypes.c_int32, ctypes.c_uint32]
        k32.GetExitCodeProcess.restype, k32.GetExitCodeProcess.argtypes = ctypes.c_int32, [ctypes.c_void_p, ctypes.c_void_p]
        k32.CloseHandle.restype, k32.CloseHandle.argtypes = ctypes.c_int32, [ctypes.c_void_p]
        last_err = ctypes.get_last_error
    else:
        k32 = _k32
        last_err = _k32.last_error
    h = k32.OpenProcess(0x1000, 0, int(pid))       # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        err = last_err()
        if err == ERROR_INVALID_PARAMETER:
            return False
        return True
    code = ctypes.c_uint32(0)
    ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
    k32.CloseHandle(h)
    return bool(ok) and code.value == W.STILL_ACTIVE


def part_b():
    section("B) Live Windows Confinement Scenarios & Latency Benchmarks")
    names = ("1) Network isolation", "2) Memory cap", "3) Timeout & orphan termination", "4) Filesystem isolation")
    if not IS_WIN:
        for n in names:
            skip(f"Scenario {n}", "Requires real Windows host; live OS confinement is not tested here")
        print("\n  Note: Part A verifies engine logic only; live OS confinement requires running on Windows.", flush=True)
        return
    scratch = tempfile.mkdtemp(prefix="winsbx_test_")
    prof = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    tag = os.urandom(4).hex()
    canary = Path(prof) / f"win_sandbox_canary_{tag}.txt"
    canary_ready = False
    try:
        canary.write_text("TOP-SECRET-" + tag, encoding="utf-8")
        canary_ready = True
    except OSError as e:
        check("B setup: create USERPROFILE canary file", False, f"{type(e).__name__}: {e}")
    probe_file = Path(prof) / f"win_sandbox_probe_{tag}.txt"
    root_file = Path(os.environ.get("SystemDrive", "C:") + "\\") / "test.txt"
    root_pre = root_file.exists()

    def run(code, timeout=30, mem=512):
        t0 = time.time()
        out, err, rc = W.run_python_windows(code, timeout, scratch, mem)
        return out, err, rc, time.time() - t0

    try:
        live = False

        def _scenario_0():
            nonlocal live
            out, err, rc, _t = run("import json, sys\nprint('LIVE', sys.version_info[0])")
            live = rc == 0 and "LIVE 3" in out
            check("0) Positive witness: sandbox launches and runs Python inside AppContainer", live, f"rc={rc} out={out!r} err={err!r}")

        _run_live_scenario("0) Positive witness", _scenario_0)
        if not live:
            for n in names:
                skip(f"Scenario {n}", "Sandbox failed to start; confinement cannot be verified without execution")
            return

        # 1) Network
        def _scenario_1():
            stop = threading.Event()
            srv = socket.socket()
            usock = None
            try:
                srv.bind(("127.0.0.1", 0))
                srv.listen(5)
                port, accepted = srv.getsockname()[1], []

                def serve():
                    srv.settimeout(0.5)
                    while not stop.is_set():
                        try:
                            c, _ = srv.accept()
                            accepted.append(1)
                            c.close()
                        except OSError:
                            pass

                threading.Thread(target=serve, daemon=True).start()
                net_code = ("import socket\nprint('STARTED', flush=True)\ntry:\n    socket.create_connection(({host!r}, {port}), timeout=5)\n    print('LEAKED', flush=True)\n"
                            "except OSError as e:\n    print('BLOCKED', type(e).__name__, getattr(e, 'winerror', None), flush=True)\n")
                out, err, rc, _t = run(net_code.format(host="8.8.8.8", port=53), 20)
                check("1a) Outbound TCP to 8.8.8.8:53 is blocked inside sandbox", "STARTED" in out and "BLOCKED" in out and "LEAKED" not in out, (out, err))
                n0 = len(accepted)
                out, err, rc, _t = run(net_code.format(host="127.0.0.1", port=port), 20)
                check("1b) Loopback TCP (127.0.0.1) is blocked (WinError 10013 expected)",
                      "STARTED" in out and "BLOCKED" in out and "LEAKED" not in out and len(accepted) == n0, (out, err, len(accepted) - n0))
                ctl = subprocess.run([sys.executable, "-c", net_code.format(host="127.0.0.1", port=port)], capture_output=True, text=True, timeout=30)
                time.sleep(0.3)
                check("1c) Control witness: unisolated host connects to same loopback server", "LEAKED" in ctl.stdout and len(accepted) > n0, (ctl.stdout, ctl.stderr))
                usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                usock.bind(("127.0.0.1", 0))
                usock.settimeout(0.2)
                uport, u_recv = usock.getsockname()[1], []

                def userve():
                    while not stop.is_set():
                        try:
                            data, _ = usock.recvfrom(64)
                            u_recv.append(data)
                        except OSError:
                            pass

                threading.Thread(target=userve, daemon=True).start()
                udp_code = ("import socket\nprint('STARTED', flush=True)\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\ns.settimeout(1.5)\n"
                            "try:\n    s.sendto(b'ping', ('127.0.0.1', {uport}))\nexcept OSError as e:\n    print('SEND_ERR', type(e).__name__, flush=True)\n"
                            "try:\n    s.sendto(bytes.fromhex('123401000001000000000000076578616d706c6503636f6d0000010001'), ('8.8.8.8', 53))\n"
                            "    s.recvfrom(512)\n    print('LEAKED', flush=True)\nexcept OSError as e:\n    print('BLOCKED', type(e).__name__, flush=True)\n").format(uport=uport)
                out, err, rc, _t = run(udp_code, 20)
                time.sleep(0.3)
                check("1d) Outbound and loopback UDP packets are blocked/dropped by kernel WFP",
                      "STARTED" in out and "BLOCKED" in out and "LEAKED" not in out and len(u_recv) == 0, (out, err, u_recv))
            finally:
                stop.set()
                if usock is not None:
                    try:
                        usock.close()
                    except OSError:
                        pass
                try:
                    srv.close()
                except OSError:
                    pass

        # 2) Memory
        def _scenario_2():
            out, err, rc, el = run("print('OK64', flush=True)\nb = bytearray(64 * 1024 * 1024)\nprint('ALLOCATED64', len(b), flush=True)", 30, 512)
            check("2a) Control witness: 64 MB allocation succeeds under 512 MB cap", rc == 0 and "ALLOCATED64" in out, (out, err))
            out, err, rc, el = run("print('STARTED', flush=True)\nb = bytearray(1024 * 1024 * 1024)\nprint('LEAKED', flush=True)", 60, 512)
            check("2b) 1 GB allocation fails under 512 MB cap (MemoryError or non-zero exit)",
                  "STARTED" in out and "LEAKED" not in out and rc != 0 and ("MemoryError" in err or rc not in (0, 1)), (rc, out, err[-300:]))
            check("2c) Memory failure completes promptly without hanging host", el < 45, el)

        # 3) Timeout & fork bomb
        def _scenario_3():
            code = ("import subprocess, sys, os\nprint('STARTED', os.getpid(), flush=True)\nspawned = 0\nfor i in range(8):\n    try:\n"
                    "        p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(600)'])\n        spawned += 1\n        print('CHILD', p.pid, flush=True)\n"
                    "    except Exception as e:\n        print('SPAWN_BLOCKED', type(e).__name__, flush=True)\nprint('SPAWNED', spawned, flush=True)\nwhile True:\n    pass\n")
            out, err, rc, el = run(code, 3)
            pids = [int(x.split()[1]) for x in out.splitlines() if x.startswith(("CHILD", "STARTED"))]
            spawned = next((int(x.split()[1]) for x in out.splitlines() if x.startswith("SPAWNED")), -1)
            check("3a) Infinite loop + child spawn terminated on timeout (exit 124)", rc == 124 and "Timed out" in err and "STARTED" in out and 2.5 <= el < 20, (rc, el, err))
            check("3b) Active process limit blocks fork bomb (at most 1 of 8 children spawned)", 0 <= spawned <= 1, (spawned, out))
            time.sleep(1.0)
            alive = [p for p in pids if _alive(p)]
            check("3c) Zero orphan processes remain after timeout (all recorded PIDs dead)", pids and not alive, alive)
            out, err, rc, el = run("print('STARTED', flush=True)\nwhile True:\n    pass", 2)
            check("3d) Pure CPU busy-loop terminated on timeout (exit 124)", rc == 124 and "STARTED" in out and el < 15, (rc, el))

        # 4) Filesystem
        def _scenario_4():
            code = ("import os, sys\nprint('STARTED', flush=True)\ndef w(p):\n    try:\n        open(p, 'w').write('x')\n        print('LEAKED-WRITE', p, flush=True)\n"
                    "    except OSError as e:\n        print('DENIED-WRITE', type(e).__name__, getattr(e, 'winerror', None), flush=True)\n"
                    "def r(p):\n    try:\n        print('LEAKED-READ', open(p).read(), flush=True)\n    except OSError as e:\n        print('DENIED-READ', type(e).__name__, flush=True)\n"
                    "w({root!r})\nw({probe!r})\nw(os.path.join(os.path.dirname(sys.executable), 'probe_win_sandbox.txt'))\nr({canary!r})\n"
                    "try:\n    os.listdir({prof!r})\n    print('LEAKED-LIST', flush=True)\nexcept OSError as e:\n    print('DENIED-LIST', type(e).__name__, flush=True)\n"
                    "open('inside.txt', 'w').write('ok')\nprint('INSIDE-OK', flush=True)\nimport json\nprint('STDLIB-OK', flush=True)\n").format(
                root=str(root_file), probe=str(probe_file), canary=str(canary), prof=prof)
            out, err, rc, el = run(code, 30)
            lines = out.splitlines()
            check("4a) Writes outside cwd (C:\\test.txt, USERPROFILE, Python root) are all denied", "STARTED" in lines and sum(1 for x in lines if x.startswith("DENIED-WRITE")) == 3
                  and not any(x.startswith("LEAKED") for x in lines), (out, err))
            check("4b) Host verification: no unauthorized files were created on disk", not probe_file.exists() and (root_file.exists() == root_pre), (probe_file.exists(), root_file.exists()))
            check("4c) Reading secret canary file and listing USERPROFILE directory are denied", "DENIED-READ PermissionError" in lines and "DENIED-LIST PermissionError" in lines and "TOP-SECRET" not in out, out)
            check("4d) Positive witness: writing inside cwd succeeds and stdlib imports work", "INSIDE-OK" in lines and "STDLIB-OK" in lines
                  and (Path(scratch) / "inside.txt").read_text() == "ok", (out, err))
            ctl = subprocess.run([sys.executable, "-c", f"print(open({str(canary)!r}).read())"], capture_output=True, text=True, timeout=30)
            check("4e) Control witness: unisolated host reads same secret canary file", canary_ready and ("TOP-SECRET-" + tag) in ctl.stdout, (canary_ready, ctl.stderr))

        def _scenario_4f():
            junc_base = tempfile.mkdtemp(prefix="winsbx_junc_")
            junc_target = os.path.join(junc_base, "real_dir")
            junc_link = os.path.join(junc_base, "ntfs_junction")
            os.makedirs(junc_target, exist_ok=True)
            try:
                mk = subprocess.run(["cmd.exe", "/c", "mklink", "/J", junc_link, junc_target], capture_output=True, text=True, timeout=15)
                if mk.returncode == 0 and os.path.isdir(junc_link):
                    try:
                        W.check_write_root(junc_link)
                        live_junc_err = ""
                    except W.SandboxError as e:
                        live_junc_err = str(e)
                    _ljo, lje, ljrc = W.run_process_windows([sys.executable, "-c", "print('LEAK')"], cwd=junc_link, timeout=10)
                    check("4f) Live Windows NTFS directory junction (mklink /J) rejected with EXIT_SANDBOX (125) before launch",
                          W._is_link_or_junction(junc_link) and "refusing symlink/junction as writable root" in live_junc_err
                          and ljrc == W.EXIT_SANDBOX and "refusing symlink/junction as writable root" in lje,
                          (W._is_link_or_junction(junc_link), live_junc_err, ljrc, lje))
                else:
                    skip("4f) Live Windows NTFS directory junction (mklink /J) rejection", f"mklink /J unavailable: {mk.stderr.strip()}")
            finally:
                try:
                    if os.path.exists(junc_link):
                        os.rmdir(junc_link)
                except OSError:
                    pass
                if not os.path.exists(junc_link):
                    shutil.rmtree(junc_base, ignore_errors=True)

        def _scenario_4g():
            j_bind = tempfile.mkdtemp(prefix="winsbx_jbind_")
            j_link = os.path.join(j_bind, "to_userprofile")
            try:
                ic_prof_before = subprocess.run(["icacls", prof], capture_output=True, text=True, errors="replace", timeout=15).stdout
                sids_prof_before = set(re.findall(r"S-1-15-2-\d+(?:-\d+)+", ic_prof_before))
                sids_canary_before = set()
                if canary_ready and canary.exists():
                    ic_c_before = subprocess.run(["icacls", str(canary)], capture_output=True, text=True, errors="replace", timeout=15).stdout
                    sids_canary_before = set(re.findall(r"S-1-15-2-\d+(?:-\d+)+", ic_c_before))

                # Try creating the junction from inside a sandboxed run first; fall back to host mklink /J so
                # SetNamedSecurityInfoW((OI)(CI)) ACL inheritance against a real junction to %USERPROFILE% is always tested.
                W.run_process_windows(["cmd.exe", "/c", "mklink", "/J", j_link, prof], cwd=j_bind, write_dirs=[j_bind], timeout=15)
                if not os.path.isdir(j_link):
                    subprocess.run(["cmd.exe", "/c", "mklink", "/J", j_link, prof], capture_output=True, text=True, timeout=15)
                if not (os.path.isdir(j_link) and W._is_link_or_junction(j_link)):
                    skip("4g) Junction inside --bind pointing to USERPROFILE does not propagate ACL inheritance", "mklink /J unavailable")
                    return

                via_junc = os.path.join(j_link, canary.name)
                probe_code = (
                    "import os\nres = []\n"
                    f"for d in ({prof!r}, {j_link!r}):\n"
                    "    try:\n"
                    "        os.listdir(d); res.append('LEAK_LIST')\n"
                    "    except OSError as e:\n"
                    "        res.append('DENIED_LIST:' + type(e).__name__)\n"
                    f"for p in ({str(canary)!r}, {via_junc!r}):\n"
                    "    try:\n"
                    "        res.append('LEAK_READ:' + open(p, encoding='utf-8').read())\n"
                    "    except OSError as e:\n"
                    "        res.append('DENIED_READ:' + type(e).__name__)\n"
                    "print(','.join(res))\n"
                )
                o_iso, e_iso, rc_iso = W.run_python_windows(probe_code, timeout=20, cwd=j_bind, write_dirs=[j_bind], isolate_session=True)
                o_sh, e_sh, rc_sh = W.run_python_windows(probe_code, timeout=20, cwd=j_bind, write_dirs=[j_bind], isolate_session=False)

                ic_prof_after = subprocess.run(["icacls", prof], capture_output=True, text=True, errors="replace", timeout=15).stdout
                sids_prof_after = set(re.findall(r"S-1-15-2-\d+(?:-\d+)+", ic_prof_after))
                new_prof_sids = sorted(sids_prof_after - sids_prof_before)

                new_canary_sids = []
                if canary_ready and canary.exists():
                    ic_c_after = subprocess.run(["icacls", str(canary)], capture_output=True, text=True, errors="replace", timeout=15).stdout
                    sids_canary_after = set(re.findall(r"S-1-15-2-\d+(?:-\d+)+", ic_c_after))
                    new_canary_sids = sorted(sids_canary_after - sids_canary_before)

                expected = "DENIED_LIST:PermissionError,DENIED_LIST:PermissionError,DENIED_READ:PermissionError,DENIED_READ:PermissionError"
                check("4g) Junction inside --bind pointing to USERPROFILE does not propagate ACL inheritance into USERPROFILE on subsequent runs",
                      new_prof_sids == [] and new_canary_sids == []
                      and rc_iso == 0 and o_iso.strip() == expected
                      and rc_sh == 0 and o_sh.strip() == expected
                      and ("TOP-SECRET-" + tag) not in (o_iso + o_sh),
                      (new_prof_sids, new_canary_sids, rc_iso, o_iso, e_iso, rc_sh, o_sh, e_sh))
            finally:
                try:
                    if os.path.exists(j_link):
                        os.rmdir(j_link)
                except OSError:
                    pass
                if not os.path.exists(j_link):
                    shutil.rmtree(j_bind, ignore_errors=True)

        def _scenario_5():
            ok, msg = W.probe()
            check("5) probe() succeeds", ok, msg)

        # 7) Startup overhead & isolated-session latency benchmarks
        def _scenario_7():
            is_ci = bool(os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"))
            std_overhead_limit_ms = 500.0 if is_ci else 100.0
            iters = 5
            W.run_process_windows([sys.executable, "-S", "-c", "pass"], cwd=scratch, timeout=15)
            t_base0 = time.perf_counter()
            for _ in range(iters):
                subprocess.run([sys.executable, "-S", "-c", "pass"], capture_output=True, timeout=15)
            base_ms = ((time.perf_counter() - t_base0) / iters) * 1000.0

            t_sbx0 = time.perf_counter()
            sbx_rcs = []
            for _ in range(iters):
                _o, _e, _r = W.run_process_windows([sys.executable, "-S", "-c", "pass"], cwd=scratch, timeout=15)
                sbx_rcs.append(_r)
            sbx_ms = ((time.perf_counter() - t_sbx0) / iters) * 1000.0
            overhead_ms = max(0.0, sbx_ms - base_ms)
            print(f"    [Benchmark] Baseline: {base_ms:.1f}ms | Sandboxed: {sbx_ms:.1f}ms | Overhead: +{overhead_ms:.1f}ms (limit < {std_overhead_limit_ms:.0f}ms)", flush=True)
            check(f"7a) Standard startup overhead (+{overhead_ms:.1f}ms; {sbx_ms:.1f}ms vs {base_ms:.1f}ms baseline) < {std_overhead_limit_ms:.0f}ms",
                  all(r == 0 for r in sbx_rcs) and overhead_ms < std_overhead_limit_ms,
                  f"overhead={overhead_ms:.1f}ms, limit={std_overhead_limit_ms:.0f}ms, sbx={sbx_ms:.1f}ms, base={base_ms:.1f}ms, rcs={sbx_rcs}")

            # Pure ephemeral session lifecycle overhead (AppContainer create/delete + cwd ACL) via cmd.exe
            cmd_exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
            t_cmd_base0 = time.perf_counter()
            for _ in range(3):
                subprocess.run([cmd_exe, "/c", "exit", "0"], capture_output=True, timeout=15)
            cmd_base_ms = ((time.perf_counter() - t_cmd_base0) / 3) * 1000.0
            t_cmd_iso0 = time.perf_counter()
            cmd_iso_rcs = []
            for _ in range(3):
                _o, _e, _r = W.run_process_windows([cmd_exe, "/c", "exit", "0"], cwd=scratch, timeout=15, isolate_session=True)
                cmd_iso_rcs.append(_r)
            cmd_iso_ms = ((time.perf_counter() - t_cmd_iso0) / 3) * 1000.0
            cmd_iso_overhead_ms = max(0.0, cmd_iso_ms - cmd_base_ms)

            # Isolated session with Python interpreter (includes NTFS ACE grant/revoke tree walk if Python lacks ALL APPLICATION PACKAGES RX)
            api = W._api_singleton()
            aap_acl = W._AclManager(api, 0, persist=False)
            try:
                aap_acl.sid = aap_acl._aap
                aap_covers_py = all((aap_acl.effective_mask(r) & W.READ_MASK) == W.READ_MASK for r in W._exe_roots(sys.executable))
            finally:
                aap_acl.close()
            cmd_iso_limit_ms = 2500.0 if is_ci else 500.0
            py_iso_limit_ms = (2500.0 if is_ci else 500.0) if aap_covers_py else (40000.0 if is_ci else 20000.0)

            t_iso0 = time.perf_counter()
            iso_rcs = []
            for _ in range(3):
                _o, _e, _r = W.run_process_windows([sys.executable, "-S", "-c", "pass"], cwd=scratch, timeout=20, isolate_session=True)
                iso_rcs.append(_r)
            iso_ms = ((time.perf_counter() - t_iso0) / 3) * 1000.0
            iso_overhead_ms = max(0.0, iso_ms - base_ms)
            print(f"    [Benchmark - isolate_session=True] Pure lifecycle (cmd): +{cmd_iso_overhead_ms:.1f}ms ({cmd_iso_ms:.1f}ms total, limit < {cmd_iso_limit_ms:.0f}ms) | With Python: +{iso_overhead_ms:.1f}ms ({iso_ms:.1f}ms total, limit < {py_iso_limit_ms:.0f}ms)", flush=True)
            check(f"7b) Isolated session latency (pure lifecycle +{cmd_iso_overhead_ms:.1f}ms < {cmd_iso_limit_ms:.0f}ms; with Python +{iso_overhead_ms:.1f}ms < {py_iso_limit_ms:.0f}ms)",
                  all(r == 0 for r in cmd_iso_rcs) and cmd_iso_overhead_ms < cmd_iso_limit_ms and all(r == 0 for r in iso_rcs) and iso_overhead_ms < py_iso_limit_ms,
                  f"cmd_iso_overhead={cmd_iso_overhead_ms:.1f}ms, cmd_limit={cmd_iso_limit_ms:.0f}ms, cmd_rcs={cmd_iso_rcs}, py_iso_overhead={iso_overhead_ms:.1f}ms, py_limit={py_iso_limit_ms:.0f}ms, iso={iso_ms:.1f}ms, rcs={iso_rcs}")

        def _scenario_8():
            import venv
            venv_dir = Path(tempfile.mkdtemp(prefix="winsbx_venv_"))
            try:
                venv.create(str(venv_dir), with_pip=False)
                venv_py = str(venv_dir / "Scripts" / "python.exe")
                venv_env = dict(os.environ, PYTHONPATH=str(HERE.parent / "lib"), PYTHONDONTWRITEBYTECODE="1")
                canary_literal = json.dumps(str(canary))
                r2_code = (
                    "try:\n"
                    f" open({canary_literal}).read(); print('LEAK')\n"
                    "except PermissionError: print('DENIED')"
                )
                venv_probe = (
                    "import json, sys, win_wrap\n"
                    "r1 = win_wrap.run_python_windows('import sys; print(sys.prefix)', timeout=25)\n"
                    f"r2 = win_wrap.run_python_windows({json.dumps(r2_code)}, timeout=25, isolate_session=True)\n"
                    "print(json.dumps({'r1': [r1[0].strip(), r1[2]], 'r2': [r2[0].strip(), r2[2]]}))\n"
                )
                vp = subprocess.run([venv_py, "-B", "-c", venv_probe], capture_output=True, text=True, env=venv_env, timeout=180)
                vdata = json.loads(vp.stdout.strip()) if vp.returncode == 0 and vp.stdout.strip() else {}
                v_ok = (
                    vp.returncode == 0
                    and os.path.normcase(os.path.realpath(vdata.get("r1", [""])[0])) == os.path.normcase(os.path.realpath(str(venv_dir)))
                    and vdata.get("r1", [None, -1])[1] == 0
                    and vdata.get("r2", ["", -1]) == ["DENIED", 0]
                )
                check("8) Virtualenv (venv): host venv runs sandboxed Python in shared and isolate_session modes while preserving canary denial",
                      v_ok, (vp.returncode, vp.stdout, vp.stderr))
            finally:
                shutil.rmtree(venv_dir, ignore_errors=True)

        # 9) Live CLI stdin piping (and DEVNULL non-hanging), UTF-8 output without PYTHONUTF8/PYTHONIOENCODING, and 4-thread isolate_session DACL concurrency
        cli_env = {k: v for k, v in os.environ.items() if k.upper() not in ("PYTHONUTF8", "PYTHONIOENCODING")}
        cli_env["PYTHONPATH"] = str(HERE.parent / "lib")
        cli_env["PYTHONDONTWRITEBYTECODE"] = "1"

        def _scenario_9ab():
            r_pipe = subprocess.run(
                [sys.executable, "-B", "-m", "win_wrap", "--", sys.executable, "-s", "-B", "-"],
                input=b'print("STDIN_PIPE_OK")\n',
                capture_output=True,
                env=cli_env,
                timeout=30,
            )
            r_devnull = subprocess.run(
                [sys.executable, "-B", "-m", "win_wrap", "--", sys.executable, "-s", "-B", "-c", "print('DEVNULL_OK')"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                env=cli_env,
                timeout=30,
            )
            check("9a) Live CLI forwards piped stdin (wwrap -- python -) and never hangs on stdin=DEVNULL",
                  r_pipe.returncode == 0 and b"STDIN_PIPE_OK" in r_pipe.stdout
                  and r_devnull.returncode == 0 and b"DEVNULL_OK" in r_devnull.stdout,
                  (r_pipe.returncode, r_pipe.stdout, r_pipe.stderr, r_devnull.returncode, r_devnull.stdout))

            uni_expected = "اختبار عربي ✅".encode("utf-8")
            r_uni = subprocess.run(
                [sys.executable, "-B", "-m", "win_wrap", "--", sys.executable, "-s", "-B", "-c", "print('اختبار عربي ✅')"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                env=cli_env,
                timeout=30,
            )
            check("9b) Live CLI preserves UTF-8 Arabic + emoji output even when PYTHONUTF8 and PYTHONIOENCODING are unset",
                  r_uni.returncode == 0 and uni_expected in r_uni.stdout and b"????" not in r_uni.stdout,
                  (r_uni.returncode, r_uni.stdout, r_uni.stderr))

        def _scenario_9c():
            conc_dir = tempfile.mkdtemp(prefix="winsbx_conc_")
            Path(conc_dir, "data.txt").write_text("CONC_OK", encoding="utf-8")
            try:
                conc_results = []
                conc_lock = threading.Lock()
                for _wave in range(3):
                    barrier = threading.Barrier(4)
                    wave_threads = []

                    def _conc_worker(w_idx):
                        barrier.wait()
                        o, e, c = W.run_python_windows(
                            f"print(open({os.path.join(conc_dir, 'data.txt')!r}).read().strip(), {w_idx})",
                            timeout=25,
                            read_dirs=[conc_dir],
                            isolate_session=True,
                        )
                        with conc_lock:
                            conc_results.append((c, o.strip(), e))

                    for idx in range(4):
                        t = threading.Thread(target=_conc_worker, args=(idx,))
                        wave_threads.append(t)
                        t.start()
                    for t in wave_threads:
                        t.join(60)
                icacls_out = subprocess.run(["icacls", conc_dir], capture_output=True, text=True, errors="replace", timeout=15).stdout
                leaked_sids = re.findall(r"S-1-15-2-\d+(?:-\d+)+", icacls_out)
                check("9c) Live 4-thread concurrent isolate_session=True (3x4 waves) succeeds 12/12 with 0 leaked ephemeral SIDs in NTFS DACL",
                      len(conc_results) == 12 and all(c == 0 and o.startswith("CONC_OK") for c, o, _ in conc_results) and leaked_sids == [],
                      (conc_results, leaked_sids, icacls_out[:400]))
            finally:
                shutil.rmtree(conc_dir, ignore_errors=True)

        def _scenario_9d():
            import venv
            # 9d) Live Arabic complex path + nested .venv under 4-thread isolate_session=True concurrency (12 tasks, 0 leaked SIDs across parent/.venv/pyvenv.cfg)
            ar_root = tempfile.mkdtemp(prefix="winsbx_ar_")
            ar_dir = os.path.join(ar_root, "مشروع تجربة (النسخة الأولى) & test", "تطبيق عملي")
            os.makedirs(ar_dir, exist_ok=True)
            try:
                ar_venv = os.path.join(ar_dir, ".venv")
                venv.create(ar_venv, with_pip=False)
                ar_vpy = os.path.join(ar_venv, "Scripts", "python.exe")
                ar_cfg = os.path.join(ar_venv, "pyvenv.cfg")
                ar_cfg_orig = Path(ar_cfg).read_bytes()
                ar_in = os.path.join(ar_dir, "بيانات دخل.txt")
                Path(ar_in).write_text("عزل عربي ✅\n", encoding="utf-8")
                ar_res = []
                ar_lk = threading.Lock()
                for _w in range(3):
                    bar = threading.Barrier(4)

                    def _ar_run(slot, w_num=_w, b=bar):
                        idx = w_num * 4 + slot
                        out_fn = f"مخرج_{idx}.txt"
                        snippet = (
                            f"import pathlib; t = pathlib.Path({ar_in!r}).read_text(encoding='utf-8').strip(); "
                            f"pathlib.Path({out_fn!r}).write_text(f'AR_{idx}:{{t}}', encoding='utf-8'); print('AR_OK', {idx})"
                        )
                        b.wait()
                        o, e, rc = W.run_process_windows(
                            [ar_vpy, "-s", "-B", "-X", "utf8", "-c", snippet],
                            cwd=ar_dir, timeout=30, max_processes=2,
                            read_dirs=[ar_dir], write_dirs=[ar_dir], isolate_session=True,
                        )
                        with ar_lk:
                            ar_res.append((idx, rc, o.strip(), e.strip()))

                    ts = [threading.Thread(target=_ar_run, args=(s,)) for s in range(4)]
                    for t in ts:
                        t.start()
                    for t in ts:
                        t.join(90)
                ar_sids = {}
                for lbl, target_p in (("parent", ar_dir), ("venv", ar_venv), ("cfg", ar_cfg)):
                    ic_out = subprocess.run(["icacls", target_p], capture_output=True, text=True, errors="replace", timeout=15).stdout
                    ar_sids[lbl] = re.findall(r"S-1-15-2-\d+(?:-\d+)+", ic_out)
                ar_files_ok = all(
                    (Path(ar_dir) / f"مخرج_{i}.txt").is_file() and f"AR_{i}:عزل عربي ✅" in (Path(ar_dir) / f"مخرج_{i}.txt").read_text(encoding="utf-8")
                    for i in range(12)
                )
                check("9d) Live Arabic path + nested .venv under 4-thread isolate_session=True (12/12) leaves 0 leaked SIDs in parent/.venv/pyvenv.cfg",
                      len(ar_res) == 12 and all(rc == 0 and o.startswith("AR_OK") for _, rc, o, _ in ar_res)
                      and ar_files_ok and Path(ar_cfg).read_bytes() == ar_cfg_orig
                      and all(v == [] for v in ar_sids.values()),
                      (ar_res[:4], ar_files_ok, ar_sids))
            finally:
                shutil.rmtree(ar_root, ignore_errors=True)

        def _scenario_9e():
            # 9e) Live CLI rejection of \??\C:\Windows and real NTFS ADS note.txt:hidden_stream without creating any host directory
            ads_tmp = tempfile.mkdtemp(prefix="winsbx_ads_")
            try:
                ads_note = os.path.join(ads_tmp, "note.txt")
                Path(ads_note).write_text("base\n", encoding="utf-8")
                ads_stream = ads_note + ":hidden_stream"
                Path(ads_stream).write_text("SECRET_ADS\n", encoding="utf-8")
                r_nt = subprocess.run(
                    [sys.executable, "-B", "-m", "win_wrap", "--isolate-session", "--bind", r"\??\C:\Windows", "--", "cmd.exe", "/c", "echo", "NO"],
                    cwd=ads_tmp, stdin=subprocess.DEVNULL, capture_output=True, env=cli_env, timeout=30,
                )
                r_ads = subprocess.run(
                    [sys.executable, "-B", "-m", "win_wrap", "--isolate-session", "--ro-bind", ads_stream, "--", "cmd.exe", "/c", "echo", "NO"],
                    cwd=ads_tmp, stdin=subprocess.DEVNULL, capture_output=True, env=cli_env, timeout=30,
                )
                check("9e) Live CLI rejects \\??\\C:\\Windows (rc=125, no folder created) and real NTFS ADS note.txt:hidden_stream (rc=125)",
                      r_nt.returncode == W.EXIT_SANDBOX and not os.path.exists(os.path.join(ads_tmp, "Windows"))
                      and r_ads.returncode == W.EXIT_SANDBOX and b"alternate data stream" in r_ads.stderr.lower(),
                      (r_nt.returncode, r_nt.stderr, os.path.exists(os.path.join(ads_tmp, "Windows")), r_ads.returncode, r_ads.stderr))
            finally:
                shutil.rmtree(ads_tmp, ignore_errors=True)

        def _scenario_6():
            problems = W.cleanup_sandbox([scratch])
            check("6) cleanup_sandbox revokes ACLs and deletes profile cleanly", problems == [], problems)

        _run_live_scenario("1) Network isolation", _scenario_1)
        _run_live_scenario("2) Memory cap", _scenario_2)
        _run_live_scenario("3) Timeout & orphan termination", _scenario_3)
        _run_live_scenario("4) Filesystem isolation", _scenario_4)
        _run_live_scenario("4f) Live NTFS junction rejection", _scenario_4f)
        _run_live_scenario("4g) Junction ACL inheritance guard", _scenario_4g)
        _run_live_scenario("5) probe()", _scenario_5)
        _run_live_scenario("7) Latency benchmarks", _scenario_7)
        _run_live_scenario("8) Virtualenv (venv)", _scenario_8)
        _run_live_scenario("9a/9b) Live CLI stdin & UTF-8", _scenario_9ab)
        _run_live_scenario("9c) Live 4-thread concurrency", _scenario_9c)
        _run_live_scenario("9d) Live Arabic path + .venv concurrency", _scenario_9d)
        _run_live_scenario("9e) Live CLI \\??\\ & ADS rejection", _scenario_9e)
        _run_live_scenario("6) cleanup_sandbox", _scenario_6)
    finally:
        try:
            canary.unlink()
        except OSError:
            pass
        for p in (probe_file,):
            try:
                p.unlink()
            except OSError:
                pass
        shutil.rmtree(scratch, ignore_errors=True)


def main():
    if sys.platform != "win32":
        print(
            f"SKIP: win-wrap test suite targets Windows 10/11 (x64); "
            f"skipping non-Windows host ({sys.platform}).",
            flush=True,
        )
        print("Result: PASS=0  FAIL=0  SKIP=1", flush=True)
        return 0
    print("== test_win_sandbox: Native Windows Sandbox (Job Objects + AppContainer + DACL) ==", flush=True)
    try:
        part_a()
        part_a_release()
        _run_live_scenario("Part B (live OS confinement)", part_b)
        _run_live_scenario("Part B-MCP (live MCP server)", part_b_mcp)
    finally:
        td = Path(tempfile.gettempdir())
        for pat in ("winsbx_fake_*", "winsbx_core_*", "winsbx_dl_*", "winsbx_proc_*", "winsbx_prof_*", "winsbx_test_*", "winsbx_venv_*", "winsbx_extra_out"):
            for p in td.glob(pat):
                shutil.rmtree(p, ignore_errors=True)
    print(f"\nResult: PASS={_res['PASS']}  FAIL={_res['FAIL']}  SKIP={_res['SKIP']}", flush=True)
    return 1 if _res["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
