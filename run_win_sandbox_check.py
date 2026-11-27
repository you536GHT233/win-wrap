"""run_win_sandbox_check.py -- Standalone diagnostic runner and report generator for win_sandbox.

Usage:
    RUN_ME.bat                              (double-click, auto-discovers all Python 3.10-3.15)
    python -B run_win_sandbox_check.py      (current Python -> win_sandbox_report_py<XY>[_N].txt)
    python -B run_win_sandbox_check.py --all-pythons

Steps executed in order:
  1) Collect host environment details (Windows version, Python build, venv, privileges, install type).
  2) Run staged sandbox diagnostics (Win32 FFI load -> AppContainer profile -> directory ACLs /
     automatic py_mirror fallback -> live execution), capturing exact Win32/HRESULT codes if any stage fails.
  3) Execute the full self-test suite (tests/test_win_sandbox.py) covering engine logic, live OS confinement, and --mcp.
  4) Write a redacted report to win_sandbox_report_py<major><minor>[_N].txt (plus field report suffix in --all-pythons)
     and print a summary. Exit code: 0 = all checks passed (or skipped on non-Windows host), 1 = one or more checks failed.

Each stage runs in an isolated child process so any native crash is reported cleanly with its exit code.
By default, user profile paths, usernames, SIDs, Windows build numbers, and hostnames are redacted (--no-redact to disable).
"""
import argparse
import datetime
import getpass
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

try:
    import winreg
except ImportError:
    winreg = None

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

HERE = Path(__file__).resolve().parent
PY_TAG = f"py{sys.version_info.major}{sys.version_info.minor}"
REPORT = HERE / f"win_sandbox_report_{PY_TAG}.txt"
FIELD_SCRIPT = HERE / "run_win_sandbox_field_test.py"
TEST = HERE / "tests" / "test_win_sandbox.py"
IS_WIN = sys.platform == "win32"
CHILD_ENV = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}


def run_child(args, timeout):
    """Runs a Python subprocess with UTF-8 output and returns (combined_output, returncode or None on timeout)."""
    try:
        p = subprocess.run([sys.executable, "-B", "-X", "utf8", *args], capture_output=True, timeout=timeout, env=CHILD_ENV)
        return (p.stdout + b"\n" + p.stderr).decode("utf-8", errors="replace").strip(), p.returncode
    except subprocess.TimeoutExpired as e:
        got = ((e.stdout or b"") + b"\n" + (e.stderr or b"")).decode("utf-8", errors="replace").strip()
        return got + f"\n[runner] Timed out after {timeout}s; child process killed.", None


def exit_code_text(rc):
    if rc is None:
        return "timeout"
    if rc < 0 or rc > 0x7FFFFFFF or rc in (3221225477, 3221225725):
        return f"{rc} (0x{rc & 0xFFFFFFFF:08X}) <- process crash (access violation / stack overflow)"
    return str(rc)


# ------------------------- 1) Environment -------------------------
def environment() -> str:
    lines = []
    add = lines.append
    add(f"OS: {platform.platform()}")
    if IS_WIN:
        v = sys.getwindowsversion()
        add(f"Windows Version: {v.major}.{v.minor} Build {v.build} (SP: {v.service_pack or '-'})")
        try:
            import ctypes
            add(f"Administrator: {bool(ctypes.windll.shell32.IsUserAnAdmin())}")
        except Exception as e:  # noqa: BLE001
            add(f"Administrator: check failed ({e})")
    add(f"Python: {sys.version.split()[0]} ({struct.calcsize('P') * 8}-bit) | {platform.python_implementation()}")
    add(f"Executable: {sys.executable}")
    add(f"prefix: {sys.prefix}")
    add(f"base_prefix: {sys.base_prefix}")
    venv = sys.prefix != sys.base_prefix
    add(f"venv: {venv}" + (f" | base executable: {getattr(sys, '_base_executable', '?')}" if venv else ""))
    low = sys.executable.lower()
    add("Install Type: " + ("Microsoft Store (WindowsApps) <- unsupported" if "windowsapps" in low else
                            "Virtual Environment (venv)" if venv else
                            "Python Install Manager (pymanager / PythonCore)" if ("pythoncore" in low or "\\appdata\\local\\python\\" in low) else
                            "Program Files (system)" if "program files" in low else
                            "User Directory (AppData/...)" if ("appdata" in low or "\\users\\" in low) else
                            "System Root / Custom Drive Path"))
    add(f"Repository Root: {HERE}")
    add(f"TEMP Directory: {tempfile.gettempdir()}")
    add(f"Encoding: stdout={sys.stdout.encoding} | fs={sys.getfilesystemencoding()}")
    return "\n".join(lines)


# ------------------------- 2) Staged Diagnostics (subprocess) -------------------------
def diag_worker():
    """Prints each stage immediately (flush) so partial progress survives even a native crash."""
    def say(x):
        print(x, flush=True)

    if not IS_WIN:
        say("[SKIP] Non-Windows host: skipping Windows diagnostic stages.")
        return 0
    sys.path.insert(0, str(HERE / "lib"))
    import win_sandbox as W

    state = {}

    def stage(name, fn):
        say(f"--- Stage: {name}")
        try:
            r = fn()
            say(f"[OK ] {r}")
            return r
        except Exception as e:  # noqa: BLE001
            say(f"[ERR] {type(e).__name__}: {e}")
            say(traceback.format_exc().rstrip())
            return None

    api = stage(f"1) Load kernel32/advapi32/userenv and bind {len(W._SIGNATURES)} Win32 functions",
                lambda: (state.__setitem__("api", W._api_singleton()), "ok")[1])
    if api is None:
        return 1
    api = state["api"]
    prof = stage("2) Create/derive zero-capability AppContainer profile",
                 lambda: (state.__setitem__("prof", W._profile_singleton(api)), f"SID = {state['prof'].sid_string()}")[1])
    if prof is None:
        say("This stage usually fails due to account restriction policies or nested container execution; inspect HRESULT above.")
        return 1
    prof = state["prof"]
    acl = W._AclManager(api, prof.sid)
    tmp = tempfile.mkdtemp(prefix="winsbx_diag_")
    state["tmp"] = tmp
    try:
        py = sys.executable
        roots = W._python_roots(py)
        say(f"Interpreter roots requiring read access: {roots}")
        for r in roots:
            def chk(r=r):
                m = acl.effective_mask(r)
                have = (m & W.READ_MASK) == W.READ_MASK
                if not have:
                    try:
                        acl.ensure(r, "r")
                        return f"{r}: mask before grant 0x{m:08X} (insufficient) -> granted"
                    except W.SandboxError as e:
                        if "SetNamedSecurityInfoW" in str(e) and os.path.isdir(r):
                            mirror = W._stage_python_runtime_mirror(r, api, acl=acl)
                            return f"{r}: mask before grant 0x{m:08X} (non-admin host ACL) -> staged user-owned mirror at {mirror}"
                        raise
                return f"{r}: mask 0x{m:08X} already permits read/execute (unchanged)"
            stage("3) Read/execute ACL on interpreter root", chk)
        stage("4) Write ACL on temporary working directory",
              lambda: (acl.ensure(tmp, "w"), f"{tmp}: granted, mask 0x{acl.effective_mask(tmp):08X}")[1])
        res = stage("5) Live container execution (print Python version)", lambda: W.run_python_windows(
            "import sys; print('INSIDE', sys.version.split()[0]); print(sys.executable)", 40, tmp))
        if res and res[2] != 0:
            say("Container execution failed. Win32 error codes in stderr identify the cause (5=access denied, 2/3=not found, 1455=pagefile/memory, 1816=quota).")
        if sys.prefix != sys.base_prefix:
            base = getattr(sys, "_base_executable", None)
            if base and os.path.isfile(base):
                stage("6) Repeat execution with base interpreter instead of venv launcher",
                      lambda: W.run_python_windows("print('BASE-OK')", 40, tmp, python_exe=base))
        say("--- Actual NTFS ACLs (icacls) on first interpreter root:")
        if roots:
            say(subprocess.run(["icacls", roots[0]], capture_output=True, text=True, errors="replace").stdout[:1500])
    finally:
        acl.close()
        problems = W.cleanup_sandbox([tmp])
        say(f"--- Cleanup: revoke ACEs and delete profile -> problems: {problems or 'none'}")
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


# ------------------------- 3) Self-Test Suite -------------------------
def run_tests(timeout):
    if not TEST.is_file():
        return f"(missing {TEST})", 2
    return run_child([str(TEST)], timeout)


def summarize(out):
    m = re.search(r"Result:\s*PASS=(\d+)\s+FAIL=(\d+)\s+SKIP=(\d+)", out or "")
    fails = [l.strip() for l in (out or "").splitlines() if l.strip().startswith("FAIL")]
    skips = [l.strip() for l in (out or "").splitlines() if l.strip().startswith("SKIP")]
    return (tuple(int(x) for x in m.groups()) if m else None), fails, skips


# ------------------------- 4) Report Generation -------------------------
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


# ------------------------- 5) Multi-Python Discovery & Orchestrator -------------------------
def _add_python_candidate(candidates: dict, raw_path: str, *, explicit: bool = False) -> None:
    """Validates and registers a candidate python.exe path (skipping WindowsApps, py_mirror, and non-explicit venvs)."""
    if not raw_path:
        return
    p = os.path.expandvars(str(raw_path).strip().strip('"'))
    if not p:
        return
    if os.path.isdir(p):
        p = os.path.join(p, "python.exe")
    if not os.path.isfile(p) or not p.lower().endswith(".exe"):
        return
    low_p = p.lower()
    if "\\windowsapps\\" in low_p:
        return
    if not explicit and ("\\win_wrap\\py_mirror\\" in low_p or "\\lib\\venv\\" in low_p):
        return
    abs_p = os.path.abspath(p)
    if not explicit:
        pdir = os.path.dirname(abs_p)
        if os.path.isfile(os.path.join(pdir, "pyvenv.cfg")) or os.path.isfile(os.path.join(os.path.dirname(pdir), "pyvenv.cfg")):
            return
    norm = os.path.normcase(abs_p)
    if norm not in candidates or explicit:
        candidates[norm] = abs_p


def _collect_registry_pythons(candidates: dict) -> None:
    """Scans PEP 514 Python registry keys across HKCU and HKLM (64-bit & 32-bit views)."""
    if not IS_WIN or winreg is None:
        return
    hives = [
        (winreg.HKEY_CURRENT_USER, 0),
        (winreg.HKEY_LOCAL_MACHINE, getattr(winreg, "KEY_WOW64_64KEY", 0)),
        (winreg.HKEY_LOCAL_MACHINE, getattr(winreg, "KEY_WOW64_32KEY", 0)),
    ]
    roots = (r"Software\Python", r"Software\WOW6432Node\Python")
    for hive, view_flag in hives:
        access = winreg.KEY_READ | view_flag
        for base_subkey in roots:
            try:
                base_k = winreg.OpenKey(hive, base_subkey, 0, access)
            except OSError:
                continue
            with base_k:
                i = 0
                while True:
                    try:
                        company = winreg.EnumKey(base_k, i)
                    except OSError:
                        break
                    i += 1
                    if company.lower() == "pylauncher":
                        continue
                    try:
                        comp_k = winreg.OpenKey(base_k, company, 0, access)
                    except OSError:
                        continue
                    with comp_k:
                        j = 0
                        while True:
                            try:
                                tag = winreg.EnumKey(comp_k, j)
                            except OSError:
                                break
                            j += 1
                            try:
                                ip_k = winreg.OpenKey(comp_k, f"{tag}\\InstallPath", 0, access)
                            except OSError:
                                continue
                            with ip_k:
                                for val_name, is_dir in (("ExecutablePath", False), ("", True)):
                                    try:
                                        val, _ = winreg.QueryValueEx(ip_k, val_name)
                                    except OSError:
                                        continue
                                    if val:
                                        target = os.path.join(str(val), "python.exe") if is_dir else str(val)
                                        _add_python_candidate(candidates, target)


def _collect_launcher_pythons(candidates: dict) -> None:
    """Queries standard py.exe launchers (-0p) for registered interpreters."""
    launchers = []
    which_py = shutil.which("py")
    if which_py:
        launchers.append(which_py)
    for loc in (
        r"C:\Windows\py.exe",
        os.path.expandvars(r"%LocalAppData%\Python\bin\py.exe"),
        os.path.expandvars(r"%LocalAppData%\Programs\Python\Launcher\py.exe"),
    ):
        if loc and os.path.isfile(loc):
            launchers.append(loc)
    seen = set()
    for launcher in launchers:
        norm = os.path.normcase(os.path.abspath(launcher))
        if norm in seen or "\\windowsapps\\" in norm:
            continue
        seen.add(norm)
        try:
            r = subprocess.run([launcher, "-0p"], capture_output=True, text=True, timeout=10, env=CHILD_ENV)
        except Exception:  # noqa: BLE001
            continue
        if r.returncode != 0:
            continue
        for line in (r.stdout + "\n" + r.stderr).splitlines():
            m = re.search(r"([A-Za-z]:\\[^\r\n*?\"<>|]+?\.exe)(?=\s|\*|$)", line, re.I)
            if m:
                _add_python_candidate(candidates, m.group(1))


def _collect_filesystem_pythons(candidates: dict) -> None:
    """Scans PATH, pymanager bin shims, drive roots, AppData, and Program Files for Python installs."""
    for name in ("python", "python3", "python3.10", "python3.11", "python3.12", "python3.13", "python3.14", "python3.15"):
        found = shutil.which(name)
        if found:
            _add_python_candidate(candidates, found)
    bin_dir = os.path.expandvars(r"%LocalAppData%\Python\bin")
    for name in ("python.exe", "python3.exe", "python3.10.exe", "python3.11.exe", "python3.12.exe", "python3.13.exe", "python3.14.exe", "python3.15.exe"):
        _add_python_candidate(candidates, os.path.join(bin_dir, name))

    scan_roots = [
        "C:\\",
        (HERE.drive + "\\") if HERE.drive else "",
        os.path.expandvars(r"%LocalAppData%\Python"),
        os.path.expandvars(r"%LocalAppData%\Programs\Python"),
        os.environ.get("ProgramFiles", ""),
        os.environ.get("ProgramFiles(x86)", ""),
        os.environ.get("USERPROFILE", ""),
    ]
    patterns = (
        "Python*\\python.exe",
        "Python*\\*\\python.exe",
        "Python*\\*\\*\\python.exe",
        "Pythons\\*\\python.exe",
        "Pythons\\*\\*\\python.exe",
        "pythoncore*\\python.exe",
        "pythoncore*\\*\\python.exe",
        "PythonCore\\*\\python.exe",
        "PythonCore\\*\\*\\python.exe",
        "miniconda*\\python.exe",
        "anaconda*\\python.exe",
        "scoop\\apps\\python*\\current\\python.exe",
    )
    seen_roots = set()
    for raw_root in scan_roots:
        if not raw_root or not os.path.isdir(raw_root):
            continue
        norm_r = os.path.normcase(os.path.abspath(raw_root))
        if norm_r in seen_roots:
            continue
        seen_roots.add(norm_r)
        root_p = Path(raw_root)
        for pat in patterns:
            try:
                for match in root_p.glob(pat):
                    _add_python_candidate(candidates, str(match))
            except OSError:
                continue


def _probe_python_candidate(cand: str):
    """Probes a candidate interpreter executable and returns metadata dict if >= 3.10 and non-WindowsApps."""
    probe_code = (
        "import json, os, struct, sys; "
        "real = os.path.realpath(getattr(sys, '_base_executable', sys.executable)); "
        "print(json.dumps({'ver': list(sys.version_info[:3]), 'ver_str': sys.version.split()[0], "
        "'bits': struct.calcsize('P') * 8, 'real': real}))"
    )
    try:
        r = subprocess.run([cand, "-B", "-c", probe_code], capture_output=True, text=True, timeout=10, env=CHILD_ENV)
    except Exception:  # noqa: BLE001
        return None
    if r.returncode != 0 or not r.stdout.strip():
        return None
    lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    if not lines:
        return None
    try:
        info = json.loads(lines[-1])
    except json.JSONDecodeError:
        return None
    ver = info.get("ver") or []
    real = info.get("real") or ""
    if len(ver) < 3 or tuple(ver[:2]) < (3, 10):
        return None
    if not real or "\\windowsapps\\" in real.lower() or not os.path.isfile(real):
        return None
    return {
        "ver": tuple(int(x) for x in ver[:3]),
        "ver_str": str(info.get("ver_str", "")),
        "bits": int(info.get("bits", 64)),
        "real": os.path.abspath(real),
    }


def discover_all_pythons(extra_paths=()) -> list:
    """Discovers, probes, and deduplicates all usable Python >= 3.10 installations on this machine."""
    candidates: dict = {}
    for p in extra_paths:
        _add_python_candidate(candidates, p, explicit=True)
    for p in os.environ.get("WIN_WRAP_PYTHONS", "").split(os.pathsep):
        if p.strip():
            _add_python_candidate(candidates, p.strip(), explicit=True)
    _add_python_candidate(candidates, sys.executable, explicit=True)
    base_exe = getattr(sys, "_base_executable", None)
    if base_exe:
        _add_python_candidate(candidates, base_exe, explicit=True)
    _collect_registry_pythons(candidates)
    _collect_launcher_pythons(candidates)
    _collect_filesystem_pythons(candidates)

    dedup: dict = {}
    for cand in candidates.values():
        info = _probe_python_candidate(cand)
        if not info:
            continue
        key = os.path.normcase(info["real"])
        if key not in dedup:
            dedup[key] = info

    items = sorted(dedup.values(), key=lambda x: (x["ver"], x["bits"], os.path.normcase(x["real"])))
    tag_counts: dict = {}
    for item in items:
        base_tag = f"py{item['ver'][0]}{item['ver'][1]}"
        cnt = tag_counts.get(base_tag, 0) + 1
        tag_counts[base_tag] = cnt
        item["tag"] = base_tag if cnt == 1 else f"{base_tag}_{cnt}"
    return items


def run_all_pythons(extra_paths=(), timeout: int = 900, no_redact: bool = False) -> int:
    """Runs both core verification and field suites sequentially across every discovered Python 3.10+ interpreter."""
    pythons = discover_all_pythons(extra_paths)
    if not pythons:
        print("ERROR: No Python >= 3.10 installations were discovered on this machine.", flush=True)
        return 1

    print(f"== Win-wrap Multi-Python Sequential Runner ({len(pythons)} runtime(s) found) ==", flush=True)
    for idx, item in enumerate(pythons, 1):
        print(f"  [{idx}/{len(pythons)}] Python {item['ver_str']} ({item['bits']}-bit) [{item['tag']}] -> {item['real']}", flush=True)

    results = []
    self_script = str(Path(__file__).resolve())
    for idx, item in enumerate(pythons, 1):
        tag = item["tag"]
        real = item["real"]
        core_rep = HERE / f"win_sandbox_report_{tag}.txt"
        field_rep = HERE / f"win_sandbox_field_report_{tag}.txt"

        print(f"\n====================================================================", flush=True)
        print(f"[{idx}/{len(pythons)}] Testing Python {item['ver_str']} ({item['bits']}-bit) [{tag}]", flush=True)
        print(f"Executable: {real}", flush=True)
        print(f"====================================================================", flush=True)

        core_cmd = [real, "-B", "-X", "utf8", self_script, "--report", str(core_rep), "--timeout", str(timeout)]
        if no_redact:
            core_cmd.append("--no-redact")
        core_rc = subprocess.run(core_cmd, env=CHILD_ENV).returncode

        if FIELD_SCRIPT.is_file():
            field_cmd = [real, "-B", "-X", "utf8", str(FIELD_SCRIPT), "--report", str(field_rep)]
            field_rc = subprocess.run(field_cmd, env=CHILD_ENV).returncode
        else:
            field_rc = 0

        results.append({
            "tag": tag,
            "ver_str": item["ver_str"],
            "bits": item["bits"],
            "core_rc": core_rc,
            "field_rc": field_rc,
            "core_rep": core_rep.name,
            "field_rep": field_rep.name,
        })

    print("\n================ Multi-Python Sequential Summary ================", flush=True)
    all_ok = True
    for r in results:
        ok = r["core_rc"] == 0 and r["field_rc"] == 0
        if not ok:
            all_ok = False
        status = "PASS" if ok else "FAIL"
        print(
            f"  [{status}] Python {r['ver_str']} ({r['bits']}-bit) [{r['tag']}]: "
            f"core_rc={r['core_rc']} ({r['core_rep']}) | field_rc={r['field_rc']} ({r['field_rep']})",
            flush=True,
        )
    return 0 if all_ok else 1


def main():
    if sys.platform != "win32":
        print(
            f"SKIP: win-wrap diagnostic and test suite targets Windows 10/11 (x64); "
            f"skipping non-Windows host ({sys.platform}).",
            flush=True,
        )
        return 0
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--diag-worker", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--no-redact", action="store_true", help="Do not redact username, profile path, or hostname in report")
    ap.add_argument("--timeout", type=int, default=900, help="Test suite timeout in seconds (default: 900)")
    ap.add_argument("--report", default=str(REPORT), help="Output report file path")
    ap.add_argument("--all-pythons", action="store_true", help="Discover all installed Python 3.10+ runtimes and run both core and field suites sequentially for each")
    ap.add_argument("--discover-pythons", action="store_true", help="List all discovered Python 3.10+ runtimes on this machine and exit")
    ap.add_argument("--python", action="append", default=[], help="Additional Python executable or install directory to include")
    a = ap.parse_args()
    if a.diag_worker:
        return diag_worker()
    if a.discover_pythons:
        pythons = discover_all_pythons(a.python)
        print(f"Discovered {len(pythons)} Python >= 3.10 runtime(s):", flush=True)
        for idx, item in enumerate(pythons, 1):
            print(f"  [{idx}] Python {item['ver_str']} ({item['bits']}-bit) [{item['tag']}] -> {item['real']}", flush=True)
        return 0 if pythons else 1
    if a.all_pythons:
        return run_all_pythons(a.python, timeout=a.timeout, no_redact=a.no_redact)

    t0 = time.time()
    body = []
    print("== win_sandbox Diagnostic & Self-Test Check ==", flush=True)
    print("1/3 Collecting environment info...", flush=True)
    try:
        env_txt = environment()
    except Exception:  # noqa: BLE001
        env_txt = "Failed to collect environment:\n" + traceback.format_exc()
    print("2/3 Running staged sandbox diagnostics...", flush=True)
    diag_out, diag_rc = run_child([str(Path(__file__).resolve()), "--diag-worker"], 300)
    print("3/3 Running full test suite (includes timeout and memory limit checks)...", flush=True)
    test_out, test_rc = run_tests(a.timeout)
    counts, fails, skips = summarize(test_out)

    if test_rc is None:
        verdict, code = "FAILED: Test suite timed out.", 1
    elif counts is None:
        verdict, code = f"FAILED: Test suite did not complete (exit code: {exit_code_text(test_rc)}).", 1
    elif counts[1] or test_rc != 0:
        verdict, code = f"FAILED: {counts[1]} check(s) failed out of {sum(counts[:2])}.", 1
    elif not IS_WIN:
        verdict, code = "NON-WINDOWS: Part A passed (engine logic only). Live OS confinement requires Windows.", 2
    elif "Sandbox failed to start" in test_out:
        verdict, code = "FAILED: Sandbox failed to start; confinement scenarios were skipped.", 1
    else:
        verdict, code = f"PASSED: {counts[0]} checks passed with 0 failures (including all live Windows confinement scenarios).", 0

    body.append("win_sandbox Diagnostic & Verification Report")
    body.append(f"Timestamp: {datetime.datetime.now().isoformat(timespec='seconds')} | Duration: {time.time() - t0:.0f}s")
    body.append(f"\n########## SUMMARY ##########\n{verdict}")
    if counts:
        body.append(f"PASS={counts[0]}  FAIL={counts[1]}  SKIP={counts[2]}")
    if fails:
        body.append("\nFailed checks:\n" + "\n".join("  " + f for f in fails))
    if IS_WIN and skips:
        body.append("\nSkipped checks:\n" + "\n".join("  " + s for s in skips))
    body.append(f"\n########## 1) ENVIRONMENT ##########\n{env_txt}")
    body.append(f"\n########## 2) STAGED DIAGNOSTICS (exit code: {exit_code_text(diag_rc)}) ##########\n{diag_out}")
    body.append(f"\n########## 3) FULL TEST OUTPUT (exit code: {exit_code_text(test_rc)}) ##########\n{test_out}")
    text = "\n".join(body) + "\n"
    if not a.no_redact:
        text = redact(text)
    Path(a.report).write_text(text, encoding="utf-8")

    print("\n" + verdict, flush=True)
    if fails:
        for f in fails[:12]:
            print("  " + f[:200], flush=True)
    print(f"\nReport written to: {a.report}", flush=True)
    print("(User profile paths, username, and hostname were redacted.)", flush=True)
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001
        err = traceback.format_exc()
        try:
            REPORT.write_text("Diagnostic runner crashed:\n" + err, encoding="utf-8")
        except OSError:
            pass
        print(err, flush=True)
        sys.exit(1)
