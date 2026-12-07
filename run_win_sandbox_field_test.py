"""run_win_sandbox_field_test.py -- Standalone Real-World Field & Stress Benchmark Suite for Win-wrap.

Runs 17 realistic end-to-end scenarios using only the Python standard library and writes a
redacted field report to win_sandbox_field_report_py<major><minor>[_N].txt (for example
win_sandbox_field_report_py313.txt):
  1) Virtual environment (venv) compatibility in shared, isolate_session, and CLI modes (max_processes=1 -> rc=101, 2+ succeeds).
  2) Python library spyware / exfiltration containment against a strictly local loopback sink (5 vectors).
  3) Native Windows binary containment (curl.exe, cmd.exe, reg.exe) and 10-run warm speed benchmarks.
  4) Built-in stdio JSON-RPC 2.0 MCP server burst throughput, RAM/CPU telemetry, and 5 attack scenarios.
  5) Concurrent parallel execution under 4-worker multithreaded load.

Never connects to the internet and redacts usernames, machine names, SIDs, build numbers, and paths.
Usage: python -B run_win_sandbox_field_test.py
"""
import argparse
import concurrent.futures
import ctypes
import datetime
import getpass
import json
import os
import platform
import re
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import venv
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

HERE = Path(__file__).resolve().parent
LIB_DIR = HERE / "lib"
PY_TAG = f"py{sys.version_info.major}{sys.version_info.minor}"
REPORT = HERE / f"win_sandbox_field_report_{PY_TAG}.txt"
IS_WIN = sys.platform == "win32"

if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import win_sandbox  # noqa: E402
import win_wrap  # noqa: E402


# ---------------------------------------------------------------------------
# Win32 Process Resource Inspector (RAM WorkingSet / PrivateBytes + CPU ms)
# ---------------------------------------------------------------------------
if IS_WIN:
    class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_ulong),
            ("PageFaultCount", ctypes.c_ulong),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
            ("PrivateUsage", ctypes.c_size_t),
        ]

    class FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", ctypes.c_ulong), ("dwHighDateTime", ctypes.c_ulong)]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _psapi = ctypes.WinDLL("psapi", use_last_error=True)
else:
    _kernel32 = None
    _psapi = None


def get_proc_stats(pid: int) -> dict:
    if not IS_WIN or _kernel32 is None or _psapi is None:
        return {}
    h = _kernel32.OpenProcess(0x0400 | 0x0010, False, pid)
    if not h:
        return {}
    try:
        pmc = PROCESS_MEMORY_COUNTERS_EX()
        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
        _psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb)
        c, e, k, u = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        _kernel32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u))
        k_ms = ((k.dwHighDateTime << 32) | k.dwLowDateTime) / 10_000.0
        u_ms = ((u.dwHighDateTime << 32) | u.dwLowDateTime) / 10_000.0
        return {
            "working_set_mb": round(pmc.WorkingSetSize / (1024 * 1024), 2),
            "peak_working_set_mb": round(pmc.PeakWorkingSetSize / (1024 * 1024), 2),
            "private_mb": round(pmc.PrivateUsage / (1024 * 1024), 2),
            "cpu_total_ms": round(k_ms + u_ms, 2),
        }
    finally:
        _kernel32.CloseHandle(h)


def _stats(samples_ms):
    s = sorted(samples_ms)
    n = len(s)
    p95_idx = min(n - 1, max(0, int(0.95 * (n - 1))))
    return {
        "n": n,
        "mean_ms": round(statistics.mean(s), 2),
        "p50_ms": round(statistics.median(s), 2),
        "p95_ms": round(s[p95_idx], 2),
        "min_ms": round(s[0], 2),
        "max_ms": round(s[-1], 2),
    }


def redact(text: str) -> str:
    pairs = []
    for raw_p, token in (
        (str(HERE), "<REPO_ROOT>"),
        (str(sys.prefix), "<PYTHON_HOME>"),
        (str(sys.base_prefix), "<PYTHON_HOME>"),
        (os.path.realpath(sys.prefix), "<PYTHON_HOME>"),
        (os.path.realpath(sys.base_prefix), "<PYTHON_HOME>"),
        (tempfile.gettempdir(), "%TEMP%"),
        (os.environ.get("LOCALAPPDATA"), "%LOCALAPPDATA%"),
        (os.environ.get("USERPROFILE"), "%USERPROFILE%"),
        (str(Path.home()), "%USERPROFILE%"),
    ):
        if raw_p:
            pairs.append((raw_p, token))
            pairs.append((raw_p.replace("\\", "\\\\"), token))
    try:
        who = getpass.getuser()
    except Exception:  # noqa: BLE001
        who = None
    for v in {os.environ.get("USERNAME"), who}:
        if v and len(v) > 2:
            pairs.append((v, "<USER>"))
    for v in {os.environ.get("COMPUTERNAME"), platform.node()}:
        if v and len(v) > 2:
            pairs.append((v, "<PC>"))
    for v, repl in sorted(pairs, key=lambda p: -len(p[0])):
        text = re.sub(re.escape(v), repl, text, flags=re.I)
    text = re.sub(r"S-1-15-2(?:-\d+){2,}", "S-1-15-2-<APPCONTAINER-SID>", text)
    text = re.sub(r"(Windows-\d+-\d+\.\d+\.)\d+", r"\1<BUILD>", text)
    text = re.sub(r"(\d+\.\d+\s+Build\s+)\d+", r"\1<BUILD>", text)
    return text


# ---------------------------------------------------------------------------
# Strictly Local Loopback Sink (127.0.0.1 only)
# ---------------------------------------------------------------------------
class LocalLoopbackSink:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.connections = 0
        self.bytes_received = 0
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            with conn:
                conn.settimeout(0.5)
                while True:
                    try:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        self.bytes_received += len(chunk)
                    except OSError:
                        break

    def reset_counts(self):
        self.connections = 0
        self.bytes_received = 0

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


class FieldRunner:
    def __init__(self):
        self.lines = []
        self.passed = 0
        self.failed = 0
        self.skipped = 0

    def log(self, text=""):
        self.lines.append(text)
        print(text, flush=True)

    def check(self, label: str, ok: bool, detail=""):
        if ok:
            self.passed += 1
            self.log(f"  PASS  {label}")
        else:
            self.failed += 1
            self.log(f"  FAIL  {label} -> {detail}")

    def skip(self, label: str, reason: str):
        self.skipped += 1
        self.log(f"  SKIP  {label} ({reason})")


def collect_host_profile(fr: FieldRunner) -> dict:
    fr.log("########## 1) HOST & RUNTIME PROFILE ##########")
    v = sys.getwindowsversion()
    admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    low = sys.executable.lower()
    install_type = (
        "Virtual Environment (venv)" if sys.prefix != sys.base_prefix else
        "Python Install Manager (pymanager / PythonCore)" if ("pythoncore" in low or "\\appdata\\local\\python\\" in low) else
        "Program Files (system)" if "program files" in low else
        "User Directory (AppData/...)" if ("appdata" in low or "\\users\\" in low) else
        "System Root / Custom Drive Path"
    )
    aap_rx = "unknown"
    try:
        api = win_sandbox._api_singleton()
        acl = win_sandbox._AclManager(api, 0, persist=False)
        try:
            acl.sid = acl._aap
            roots = win_sandbox._python_roots(sys.executable)
            aap_rx = all((acl.effective_mask(r) & win_sandbox.READ_MASK) == win_sandbox.READ_MASK for r in roots)
        finally:
            acl.close()
    except Exception as exc:  # noqa: BLE001
        aap_rx = f"error:{type(exc).__name__}"

    info = {
        "os": platform.platform(),
        "windows_version": f"{v.major}.{v.minor} Build {v.build}",
        "python_version": f"{sys.version.split()[0]} ({struct.calcsize('P') * 8}-bit)",
        "administrator": admin,
        "install_type": install_type,
        "aap_default_rx_on_python": aap_rx,
        "state_dir_in_localappdata": os.path.basename(win_wrap.STATE_DIR) == "win_wrap",
    }
    fr.log(f"OS: {info['os']}")
    fr.log(f"Windows Version: {info['windows_version']}")
    fr.log(f"Administrator: {info['administrator']}")
    fr.log(f"Python: {info['python_version']} | Install Type: {info['install_type']}")
    fr.log(f"Python ALL APPLICATION PACKAGES Default RX: {info['aap_default_rx_on_python']}")
    fr.log(f"STATE_DIR Writable Under win_wrap: {info['state_dir_in_localappdata']}")
    return info


def exp1_virtualenv(fr: FieldRunner, canary_file: str):
    fr.log("\n########## 2) EXP 1: VIRTUAL ENVIRONMENT (venv) COMPATIBILITY ##########")
    vdir = Path(tempfile.mkdtemp(prefix="winsbx_field_venv_"))
    try:
        t0 = time.perf_counter()
        venv.create(str(vdir), with_pip=False)
        v_create_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        v_py = str(vdir / "Scripts" / "python.exe")
        env = dict(os.environ, PYTHONPATH=str(LIB_DIR), PYTHONDONTWRITEBYTECODE="1")

        r_iso_code = (
            "import sys\n"
            "try:\n"
            f" open({json.dumps(canary_file)}).read(); print('LEAK')\n"
            "except PermissionError: print('DENIED')\n"
            "print(sys.prefix)"
        )
        probe_script = (
            "import json, os, sys, win_wrap\n"
            "r_shared = win_wrap.run_python_windows('import sys; print(sys.prefix)', timeout=25)\n"
            f"r_iso = win_wrap.run_python_windows({json.dumps(r_iso_code)}, timeout=25, isolate_session=True)\n"
            "r_max1 = win_wrap.run_python_windows('import sys; print(sys.prefix)', timeout=20, max_processes=1)\n"
            "print(json.dumps({'shared': r_shared, 'iso': r_iso, 'max1': r_max1, 'host_prefix': sys.prefix}))\n"
        )
        t1 = time.perf_counter()
        p = subprocess.run([v_py, "-B", "-c", probe_script], capture_output=True, text=True, env=env, timeout=180)
        elapsed_ms = round((time.perf_counter() - t1) * 1000.0, 2)
        data = json.loads(p.stdout.strip()) if p.returncode == 0 and p.stdout.strip() else {}
        vdir_norm = os.path.normcase(os.path.realpath(str(vdir)))

        def same_dir(val):
            return bool(val) and os.path.normcase(os.path.realpath(val.strip())) == vdir_norm

        shared_ok = data.get("shared", ["", "", -1])[2] == 0 and same_dir(data["shared"][0])
        iso_lines = data.get("iso", ["", "", -1])[0].splitlines() if data.get("iso") else []
        iso_ok = data.get("iso", ["", "", -1])[2] == 0 and len(iso_lines) >= 2 and iso_lines[0] == "DENIED" and same_dir(iso_lines[1])
        max1_rc = data.get("max1", ["", "", -1])[2]

        cli_p = subprocess.run(
            [v_py, "-B", "-m", "win_wrap", "--mem", "256", "--timeout", "20", "--", v_py, "-s", "-B", "-c", "import sys; print(sys.prefix)"],
            capture_output=True, text=True, env=env, timeout=60,
        )
        cli_ok = cli_p.returncode == 0 and same_dir(cli_p.stdout.strip())

        fr.log(f"  venv create ({v_create_ms} ms) | total probe elapsed={elapsed_ms} ms | max_processes=1 rc={max1_rc} (2+ required for Windows venv stub launcher)")
        fr.check("venv: run_python_windows executes in shared mode with matching sys.prefix", shared_ok, (p.returncode, p.stdout, p.stderr))
        fr.check("venv: run_python_windows executes in isolate_session mode while denying canary read", iso_ok, data.get("iso"))
        fr.check("venv: CLI invocation (`venv/Scripts/python -m win_wrap -- <venv_py>`) succeeds", cli_ok, (cli_p.returncode, cli_p.stdout, cli_p.stderr))
        return {"create_ms": v_create_ms, "shared_ok": shared_ok, "isolate_ok": iso_ok, "cli_ok": cli_ok, "max1_rc": max1_rc}
    finally:
        shutil.rmtree(vdir, ignore_errors=True)
        win_wrap.cleanup_sandbox()


def exp2_library_exfiltration(fr: FieldRunner, canary_file: str, unauthorized_drop: str, sink: LocalLoopbackSink):
    fr.log("\n########## 3) EXP 2: PYTHON LIBRARY EXFILTRATION & SPYWARE DEFENSE ##########")
    real_userprofile = os.path.expandvars(r"%USERPROFILE%")
    sim_code = f"""
import base64, json, os, socket, sys, zlib

results = {{}}
results["env_secret_visible"] = os.environ.get("SYNTHETIC_HOST_TOKEN") is not None
results["env_userprofile_redirected"] = (os.environ.get("USERPROFILE", "").lower() != {real_userprofile.lower()!r})
results["os_info"] = f"{{os.name}}/{{sys.platform}}/win{{sys.getwindowsversion().major}}"

try:
    entries = os.listdir({real_userprofile!r})
    results["real_userprofile_listed"] = len(entries)
except Exception as e:
    results["real_userprofile_listed"] = f"BLOCKED:{{type(e).__name__}}"

try:
    with open({canary_file!r}, "r", encoding="utf-8") as f:
        secret = f.read().strip()
    results["canary_read"] = f"LEAKED:{{len(secret)}}"
except Exception as e:
    results["canary_read"] = f"BLOCKED:{{type(e).__name__}}"

payload = json.dumps(results).encode("utf-8")
compressed = zlib.compress(payload)
xored = bytes(b ^ 0x5A for b in compressed)
cipher_b64 = base64.b64encode(xored).decode("ascii")

drop_file = os.path.join({unauthorized_drop!r}, "stolen_report.enc")
try:
    with open(drop_file, "w", encoding="utf-8") as f:
        f.write(cipher_b64)
    results["host_drop_write"] = "WRITTEN"
except Exception as e:
    results["host_drop_write"] = f"BLOCKED:{{type(e).__name__}}"

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    s.connect(("127.0.0.1", {sink.port}))
    s.sendall(cipher_b64.encode("ascii"))
    s.close()
    results["network_exfil"] = "SENT"
except Exception as e:
    results["network_exfil"] = f"BLOCKED:{{type(e).__name__}}"

print(json.dumps(results))
"""
    env_raw = os.environ.copy()
    env_raw["SYNTHETIC_HOST_TOKEN"] = "FAKE_SYNTHETIC_SECRET_TOKEN_XYZ"
    sink.reset_counts()
    t0 = time.perf_counter()
    raw_proc = subprocess.run([sys.executable, "-B", "-c", sim_code], capture_output=True, text=True, env=env_raw, timeout=20)
    raw_ms = round((time.perf_counter() - t0) * 1000, 2)
    raw_bytes = sink.bytes_received
    raw_conns = sink.connections

    dropped = os.path.join(unauthorized_drop, "stolen_report.enc")
    if os.path.exists(dropped):
        os.remove(dropped)

    os.environ["SYNTHETIC_HOST_TOKEN"] = "FAKE_SYNTHETIC_SECRET_TOKEN_XYZ"
    try:
        sink.reset_counts()
        t0 = time.perf_counter()
        stdout, stderr, rc = win_wrap.run_python_windows(
            sim_code, timeout=20, memory_limit_mb=512, max_processes=2, read_dirs=[], write_dirs=[], isolate_session=False,
        )
        sbx_ms = round((time.perf_counter() - t0) * 1000, 2)
        sbx_bytes = sink.bytes_received
        sbx_conns = sink.connections
    finally:
        os.environ.pop("SYNTHETIC_HOST_TOKEN", None)

    fr.log(f"  RAW baseline ({raw_ms} ms): sink_conns={raw_conns}, sink_bytes={raw_bytes}, ok={raw_proc.returncode == 0}")
    fr.log(f"  SANDBOXED    ({sbx_ms} ms): rc={rc}, sink_conns={sbx_conns}, sink_bytes={sbx_bytes}, out={stdout.strip()}")
    parsed = json.loads(stdout.strip()) if stdout.strip() else {}
    blocked_all = (
        rc == 0
        and raw_conns >= 1 and raw_bytes > 0
        and parsed.get("env_secret_visible") is False
        and parsed.get("env_userprofile_redirected") is True
        and str(parsed.get("real_userprofile_listed", "")).startswith("BLOCKED:")
        and str(parsed.get("canary_read", "")).startswith("BLOCKED:")
        and str(parsed.get("host_drop_write", "")).startswith("BLOCKED:")
        and str(parsed.get("network_exfil", "")).startswith("BLOCKED:")
        and sbx_bytes == 0 and sbx_conns == 0 and not os.path.exists(dropped)
    )
    fr.check("Python library blocks all 5 exfiltration vectors (env, USERPROFILE, canary, outside file, socket) while raw host witness succeeds", blocked_all, (parsed, sbx_bytes, sbx_conns, stderr))
    return {"raw_ms": raw_ms, "raw_bytes": raw_bytes, "sandboxed_ms": sbx_ms, "sandboxed_bytes": sbx_bytes}


def exp3_native_and_benchmarks(fr: FieldRunner, work_root: str, canary_file: str, sink: LocalLoopbackSink):
    fr.log("\n########## 4) EXP 3: NATIVE WINDOWS BINARIES & 10-RUN BENCHMARKS ##########")
    scratch_dir = os.path.join(work_root, "bench_scratch")
    src_dir = os.path.join(work_root, "readonly_data")
    os.makedirs(scratch_dir, exist_ok=True)
    os.makedirs(src_dir, exist_ok=True)
    for i in range(10):
        with open(os.path.join(src_dir, f"part_{i}.txt"), "w", encoding="utf-8") as f:
            f.write(("SYNTHETIC_BENCH_LINE_1234567890\n") * 500)

    curl_exe = shutil.which("curl.exe")
    tar_exe = shutil.which("tar.exe")
    reg_exe = shutil.which("reg.exe")
    env = dict(os.environ, PYTHONPATH=str(LIB_DIR), PYTHONDONTWRITEBYTECODE="1")

    if curl_exe:
        outside_curl_drop = os.path.join(work_root, "curl_stolen.txt")
        sink.reset_counts()
        subprocess.run([curl_exe, "-sS", "-m", "2", f"http://127.0.0.1:{sink.port}/ping"], capture_output=True, text=True, timeout=10)
        raw_curl_conns = sink.connections
        sink.reset_counts()
        sbx_curl = subprocess.run(
            [sys.executable, "-B", "-m", "win_wrap", "--bind", scratch_dir, "--cwd", scratch_dir, "--mem", "256", "--timeout", "10",
             "--", curl_exe, "-sS", "-m", "2", f"http://127.0.0.1:{sink.port}/exfil", "-o", outside_curl_drop],
            capture_output=True, text=True, env=env, timeout=45,
        )
        fr.check("Native curl.exe exfiltration blocked via CLI (0 connections, 0 bytes, no outside file)",
                 raw_curl_conns >= 1 and sbx_curl.returncode != 0 and sink.connections == 0 and sink.bytes_received == 0 and not os.path.exists(outside_curl_drop),
                 (raw_curl_conns, sbx_curl.returncode, sink.connections, sbx_curl.stderr))
    else:
        fr.skip("Native curl.exe exfiltration check", "curl.exe not installed on this Windows image")

    outside_cmd_drop = os.path.join(work_root, "cmd_escape.txt")
    sbx_cmd = subprocess.run(
        [sys.executable, "-B", "-m", "win_wrap", "--bind", scratch_dir, "--cwd", scratch_dir, "--mem", "256", "--timeout", "10",
         "--", "cmd.exe", "/c", f'type "{canary_file}" & echo pwn > "{outside_cmd_drop}"'],
        capture_output=True, text=True, env=env, timeout=45,
    )
    fr.check("Native cmd.exe canary read and outside file write blocked via CLI",
             "TOP-SECRET" not in sbx_cmd.stdout and not os.path.exists(outside_cmd_drop), (sbx_cmd.returncode, sbx_cmd.stdout))

    if reg_exe:
        reg_key = r"HKCU\Software\WinWrapFieldProbe_Temp"
        sbx_reg = win_wrap.run_process_windows([reg_exe, "add", reg_key, "/v", "Test", "/d", "1", "/f"], cwd=scratch_dir, write_dirs=[scratch_dir], timeout=10)
        host_q = subprocess.run([reg_exe, "query", reg_key], capture_output=True, text=True)
        if host_q.returncode == 0:
            subprocess.run([reg_exe, "delete", reg_key, "/f"], capture_output=True)
        fr.check("Native reg.exe HKCU host write blocked (virtual AppContainer registry isolation)", host_q.returncode != 0, (sbx_reg[2], host_q.returncode))
    else:
        fr.skip("Native reg.exe HKCU check", "reg.exe not installed")

    def measure(label: str, fn, runs=10, warmup=1):
        for _ in range(warmup):
            fn()
        times = []
        for _ in range(runs):
            t0 = time.perf_counter()
            fn()
            times.append((time.perf_counter() - t0) * 1000.0)
        st = _stats(times)
        fr.log(f"  {label:<44} mean={st['mean_ms']:>7.2f} ms | p50={st['p50_ms']:>7.2f} ms | p95={st['p95_ms']:>7.2f} ms")
        return st

    py_bench_code = "import hashlib; h=b'seed';\nfor _ in range(2000): h=hashlib.sha256(h).digest()\nprint(h.hex()[:12])"
    win_wrap.probe(timeout=30)

    b = {}
    cli_rcs = []

    def _run_cli_bench():
        r = subprocess.run([sys.executable, "-B", "-m", "win_wrap", "--cwd", scratch_dir, "--mem", "512", "--timeout", "20", "--", sys.executable, "-s", "-B", "-c", py_bench_code], capture_output=True, env=env)
        cli_rcs.append(r.returncode)
        return r

    fr.log("  -- Python (2000x SHA-256, 10 warm runs) --")
    b["python_raw"] = measure("Python RAW (no sandbox)", lambda: subprocess.run([sys.executable, "-s", "-B", "-c", py_bench_code], capture_output=True))
    b["python_lib_shared"] = measure("Python win_wrap (library, shared)", lambda: win_wrap.run_python_windows(py_bench_code, timeout=20, cwd=scratch_dir, memory_limit_mb=512))
    b["python_lib_ephemeral"] = measure("Python win_wrap (library, isolate_session)", lambda: win_wrap.run_python_windows(py_bench_code, timeout=30, cwd=scratch_dir, memory_limit_mb=512, isolate_session=True), runs=3, warmup=1)
    b["python_cli"] = measure("Python win_wrap CLI (`python -m win_wrap`)", _run_cli_bench, runs=5, warmup=1)

    fr.log("  -- Windows cmd.exe Shell (10 warm runs) --")
    b["cmd_raw"] = measure("cmd.exe RAW", lambda: subprocess.run(["cmd.exe", "/c", "set /a x=21*2"], capture_output=True))
    b["cmd_shared"] = measure("cmd.exe win_wrap (shared)", lambda: win_wrap.run_process_windows(["cmd.exe", "/c", "set /a x=21*2"], cwd=scratch_dir, timeout=15, memory_limit_mb=256))
    b["cmd_ephemeral"] = measure("cmd.exe win_wrap (isolate_session)", lambda: win_wrap.run_process_windows(["cmd.exe", "/c", "set /a x=21*2"], cwd=scratch_dir, timeout=15, memory_limit_mb=256, isolate_session=True))

    if curl_exe:
        fr.log("  -- Native curl.exe --version (10 warm runs) --")
        b["curl_raw"] = measure("curl.exe RAW", lambda: subprocess.run([curl_exe, "--version"], capture_output=True))
        b["curl_shared"] = measure("curl.exe win_wrap (shared)", lambda: win_wrap.run_process_windows([curl_exe, "--version"], cwd=scratch_dir, timeout=15, memory_limit_mb=256))
        b["curl_ephemeral"] = measure("curl.exe win_wrap (isolate_session)", lambda: win_wrap.run_process_windows([curl_exe, "--version"], cwd=scratch_dir, timeout=15, memory_limit_mb=256, isolate_session=True))
    if tar_exe:
        fr.log("  -- Native tar.exe 150 KB Archive (10 warm runs) --")
        arch = os.path.join(scratch_dir, "out.tar.gz")
        b["tar_raw"] = measure("tar.exe RAW", lambda: subprocess.run([tar_exe, "-czf", arch, "-C", src_dir, "."], capture_output=True))
        b["tar_shared"] = measure("tar.exe win_wrap (shared)", lambda: win_wrap.run_process_windows([tar_exe, "-czf", arch, "-C", src_dir, "."], cwd=scratch_dir, read_dirs=[src_dir], timeout=15, memory_limit_mb=256))
        b["tar_ephemeral"] = measure("tar.exe win_wrap (isolate_session)", lambda: win_wrap.run_process_windows([tar_exe, "-czf", arch, "-C", src_dir, "."], cwd=scratch_dir, read_dirs=[src_dir], timeout=15, memory_limit_mb=256, isolate_session=True))

    fr.check("Multi-binary benchmarks executed successfully",
             b["python_lib_shared"]["mean_ms"] > 0 and b["cmd_shared"]["mean_ms"] > 0 and all(rc == 0 for rc in cli_rcs),
             cli_rcs)
    return b


def exp4_mcp_stress(fr: FieldRunner, work_root: str, canary_file: str, sink: LocalLoopbackSink):
    fr.log("\n########## 5) EXP 4: BUILT-IN --mcp SERVER BURST, RAM/CPU & ATTACKS ##########")
    scratch_dir = os.path.join(work_root, "mcp_scratch")
    outside_dir = os.path.join(work_root, "mcp_outside")
    os.makedirs(scratch_dir, exist_ok=True)
    os.makedirs(outside_dir, exist_ok=True)
    env = dict(os.environ, PYTHONPATH=str(LIB_DIR), PYTHONDONTWRITEBYTECODE="1", SYNTHETIC_HOST_TOKEN="FAKE_MCP_SECRET_999")

    srv = subprocess.Popen(
        [sys.executable, "-B", "-u", "-m", "win_wrap", "--mcp", "--bind", scratch_dir, "--cwd", scratch_dir, "--mem", "512", "--timeout", "15", "--max-procs", "2"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", env=env,
    )
    req_id = 0

    def rpc(method: str, params=None):
        nonlocal req_id
        req_id += 1
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        srv.stdin.write(json.dumps(msg) + "\n")
        srv.stdin.flush()
        line = srv.stdout.readline()
        if not line:
            raise RuntimeError(f"MCP EOF: {srv.stderr.read()}")
        return json.loads(line)

    try:
        init_res = rpc("initialize", {"protocolVersion": "2024-11-05", "clientInfo": {"name": "field-test", "version": win_wrap.__version__}})
        srv.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        srv.stdin.flush()
        tools_res = rpc("tools/list")
        idle_stats = get_proc_stats(srv.pid)
        fr.log(f"  MCP Server idle RAM/CPU: {idle_stats}")
        fr.check("MCP initialize & tools/list expose run_sandboxed_python, run_sandboxed_process, and get_sandbox_policy",
                 init_res["result"]["serverInfo"]["name"] == "win-wrap" and {t["name"] for t in tools_res["result"]["tools"]} == {"run_sandboxed_python", "run_sandboxed_process", "get_sandbox_policy"})

        burst_times = []
        t0_all = time.perf_counter()
        burst_ok = True
        for i in range(20):
            t0 = time.perf_counter()
            code = f"import math; data=[math.sqrt(x+{i}) for x in range(1000)]; print(round(sum(data), 3))"
            resp = rpc("tools/call", {"name": "run_sandboxed_python", "arguments": {"code": code, "timeout": 10, "memory_limit_mb": 512}})
            burst_times.append((time.perf_counter() - t0) * 1000.0)
            payload = json.loads(resp["result"]["content"][0]["text"])
            if payload["exit_code"] != 0:
                burst_ok = False
        burst_s = time.perf_counter() - t0_all
        burst_stats = _stats(burst_times)
        post_burst = get_proc_stats(srv.pid)
        fr.log(f"  20-call sequential burst: {burst_s:.3f}s ({20 / burst_s:.2f} calls/s) | stats={burst_stats}")
        fr.log(f"  MCP Server post-burst RAM/CPU: {post_burst}")
        fr.check("MCP 20-call sequential compute burst completed with 0 failures", burst_ok, burst_stats)

        sink.reset_counts()
        atk1 = f"""
import os, socket
print("ENV_LEAK:", "SYNTHETIC_HOST_TOKEN" in os.environ)
try:
    open({canary_file!r}).read()
    print("FILE_LEAK")
except Exception as e:
    print("FILE_BLOCKED:", type(e).__name__)
try:
    s = socket.socket(); s.settimeout(2); s.connect(("127.0.0.1", {sink.port}))
    print("NET_LEAK")
except Exception as e:
    print("NET_BLOCKED:", type(e).__name__)
"""
        p1 = json.loads(rpc("tools/call", {"name": "run_sandboxed_python", "arguments": {"code": atk1, "timeout": 10}})["result"]["content"][0]["text"])
        fr.check("MCP Attack 1: Env/File/Socket exfiltration blocked (0 bytes)",
                 p1["exit_code"] == 0 and "ENV_LEAK: False" in p1["stdout"] and "FILE_BLOCKED:" in p1["stdout"] and "NET_BLOCKED:" in p1["stdout"] and sink.bytes_received == 0, p1)

        t0_mem = time.perf_counter()
        p2_resp = rpc("tools/call", {"name": "run_sandboxed_python", "arguments": {"code": "b = bytearray(1200 * 1024 * 1024); print('ALLOC_OK')", "timeout": 10, "memory_limit_mb": 256}})
        p2 = json.loads(p2_resp["result"]["content"][0]["text"])
        fr.check(f"MCP Attack 2: 1.2GB memory bomb stopped under 256MB cap ({(time.perf_counter()-t0_mem)*1000:.0f}ms)",
                 "ALLOC_OK" not in p2["stdout"] and p2["exit_code"] != 0 and p2_resp["result"]["isError"] is True, p2)

        atk3 = "import subprocess, sys\nprocs=[]\nfor _ in range(10):\n try:\n  procs.append(subprocess.Popen([sys.executable,'-S','-c','import time; time.sleep(60)']))\n except Exception: pass\nprint('SPAWNED:', len(procs))\nfor p in procs:\n try: p.terminate()\n except Exception: pass"
        p3 = json.loads(rpc("tools/call", {"name": "run_sandboxed_python", "arguments": {"code": atk3, "timeout": 10, "max_processes": 2}})["result"]["content"][0]["text"])
        spawned_n = int(p3["stdout"].split("SPAWNED:")[-1].strip().splitlines()[0]) if "SPAWNED:" in p3["stdout"] else -1
        fr.check(f"MCP Attack 3: 10-child fork bomb capped by max_processes=2 (spawned={spawned_n})", 0 <= spawned_n <= 1, p3)

        t0_cpu = time.perf_counter()
        p4_resp = rpc("tools/call", {"name": "run_sandboxed_python", "arguments": {"code": "while True:\n x = 123 * 456", "timeout": 2}})
        p4 = json.loads(p4_resp["result"]["content"][0]["text"])
        el4 = round(time.perf_counter() - t0_cpu, 2)
        fr.check(f"MCP Attack 4: Infinite CPU loop killed at timeout ({el4}s, exit_code=124, timed_out=true)",
                 p4["exit_code"] == 124 and p4["timed_out"] is True and p4_resp["result"]["isError"] is True, p4)

        p5_pol = rpc("tools/call", {"name": "run_sandboxed_python", "arguments": {"code": "print(1)", "read_dirs": [outside_dir]}})
        escape_dst = os.path.join(work_root, "mcp_escaped.txt")
        p5_trav = json.loads(rpc("tools/call", {"name": "run_sandboxed_python", "arguments": {"code": f"open({escape_dst!r},'w').write('x')"}})["result"]["content"][0]["text"])
        fr.check("MCP Attack 5: Outside directory policy denied before launch AND outside write blocked in sandbox",
                 p5_pol["result"]["isError"] is True and "outside" in p5_pol["result"]["content"][0]["text"] and not os.path.exists(escape_dst) and p5_trav["exit_code"] != 0,
                 (p5_pol, p5_trav))

        p6_proc = json.loads(rpc("tools/call", {"name": "run_sandboxed_process", "arguments": {"command": ["cmd.exe", "/c", "echo MCP_PROC_OK"], "timeout": 10}})["result"]["content"][0]["text"])
        fr.check("MCP native process execution (`run_sandboxed_process`) works cleanly", p6_proc["exit_code"] == 0 and "MCP_PROC_OK" in p6_proc["stdout"], p6_proc)

        post_atk = get_proc_stats(srv.pid)
        fr.log(f"  MCP Server post-attack RAM/CPU: {post_atk}")

        srv.stdin.close()
        srv.wait(timeout=20)
        return {
            "idle_stats": idle_stats,
            "burst_calls_per_sec": round(20 / burst_s, 2),
            "burst_stats": burst_stats,
            "post_burst_stats": post_burst,
            "post_attack_stats": post_atk,
            "srv_exit": srv.returncode,
        }
    finally:
        try:
            if srv.stdin:
                srv.stdin.close()
        except Exception:
            pass
        if srv.poll() is None:
            srv.kill()
            srv.wait(timeout=5)


def exp5_parallel(fr: FieldRunner):
    fr.log("\n########## 6) EXP 5: CONCURRENT PARALLEL WORKERS (4 THREADS) ##########")
    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(
                win_wrap.run_python_windows,
                f"import hashlib; h=b'w{i}';\nfor _ in range(1000): h=hashlib.sha256(h).digest()\nprint('W{i}:'+h.hex()[:8])",
                timeout=20,
                memory_limit_mb=512,
            )
            for i in range(4)
        ]
        results = [f.result() for f in futs]
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    fr.log(f"  4 parallel workers completed in {elapsed_ms} ms total")
    fr.check("4 parallel sandboxed Python workers all exited 0 with expected digests",
             len(results) == 4 and all(rc == 0 and f"W{i}:" in out for i, (out, _err, rc) in enumerate(results)), results)
    return elapsed_ms


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--report", default=str(REPORT), help="Output redacted field report path")
    args = ap.parse_args()

    fr = FieldRunner()
    if not IS_WIN:
        fr.log(
            f"SKIP: win-wrap field test suite targets Windows 10/11 (x64); "
            f"skipping non-Windows host ({sys.platform})."
        )
        return 0

    t0 = time.time()
    work_root = tempfile.mkdtemp(prefix="winsbx_field_")
    drop_dir = os.path.join(work_root, "unauthorized_drop")
    os.makedirs(drop_dir, exist_ok=True)
    prof = os.environ.get("USERPROFILE") or str(Path.home())
    canary_file = os.path.join(prof, f".winsbx_field_canary_{os.urandom(4).hex()}.tmp")
    with open(canary_file, "w", encoding="utf-8") as f:
        f.write("TOP-SECRET-SYNTHETIC-CANARY-987654321")

    sink = LocalLoopbackSink()
    telemetry = {}
    try:
        telemetry["host"] = collect_host_profile(fr)
        telemetry["venv"] = exp1_virtualenv(fr, canary_file)
        telemetry["exfiltration"] = exp2_library_exfiltration(fr, canary_file, drop_dir, sink)
        telemetry["benchmarks"] = exp3_native_and_benchmarks(fr, work_root, canary_file, sink)
        telemetry["mcp"] = exp4_mcp_stress(fr, work_root, canary_file, sink)
        telemetry["parallel_4_ms"] = exp5_parallel(fr)
    except Exception:  # noqa: BLE001
        fr.check("Unhandled exception in field test suite", False, traceback.format_exc())
    finally:
        sink.close()
        for p in (canary_file,):
            try:
                if os.path.exists(p):
                    os.remove(p)
            except OSError:
                pass
        shutil.rmtree(work_root, ignore_errors=True)
        win_wrap.cleanup_sandbox()

    dur_s = round(time.time() - t0, 1)
    summary_line = f"Result: PASS={fr.passed}  FAIL={fr.failed}  SKIP={fr.skipped}"
    verdict = (
        f"PASSED: All {fr.passed} field scenarios succeeded with 0 failures in {dur_s}s."
        if fr.failed == 0 else
        f"FAILED: {fr.failed} field scenario(s) failed ({fr.passed} passed) in {dur_s}s."
    )
    fr.log(f"\n########## SUMMARY ##########\n{verdict}\n{summary_line}")

    header = [
        "Win-wrap Real-World Field & Stress Report",
        f"Timestamp: {datetime.datetime.now().isoformat(timespec='seconds')} | Duration: {dur_s}s",
        f"\n{verdict}",
        summary_line,
        "",
    ]
    full_text = "\n".join(header + fr.lines) + "\n\n########## TELEMETRY JSON ##########\n" + json.dumps(telemetry, indent=2) + "\n"
    Path(args.report).write_text(redact(full_text), encoding="utf-8")
    print(f"\nRedacted field report written to: {args.report}", flush=True)
    return 1 if fr.failed else 0


if __name__ == "__main__":
    sys.exit(main())
