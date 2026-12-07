[English](USAGE.md) | [Arabic version](USAGE.ar.md) · [Home](README.md) · [MCP & Multi-Language Hooks](INTEGRATION_HOOKS_WIN.md) · [Technical Architecture](WIN_SANDBOX.md) · [Security Policy](SECURITY.md)

# Win-wrap (`wwrap`) Beginner & User Manual (`v0.1.2`)

### A step-by-step guide for first-time users and developers: verify your Windows PC, install or download `wwrap.exe`, use everyday CLI/Python/MCP options, and solve common issues.

> [!NOTE]
> Looking for low-level Win32 struct layouts, ACL hex bitmasks (`0xFF`, `0x001200A9`, `0x001301FF`), SID mechanics, `py_mirror` internals, or full 8-environment benchmark matrices? See **[WIN_SANDBOX.md](WIN_SANDBOX.md)** and **[SECURITY.md](SECURITY.md)**.

---

## Contents

1. [Part 1: Step-by-Step Getting Started](#part-1-step-by-step-getting-started)
2. [Part 2: Everyday Python API and CLI Flags](#part-2-everyday-python-api-and-cli-flags)
3. [Part 3: Integration Recipes and 5 Practical Examples](#part-3-integration-recipes-and-5-practical-examples)
4. [Part 4: Exit Codes and Troubleshooting](#part-4-exit-codes-and-troubleshooting)

---

## Part 1: Step-by-Step Getting Started

### 1.1 Requirements

| Requirement | Supported & Verified | Notes |
| :--- | :--- | :--- |
| **Operating System** | **Windows 10** and **Windows 11 (`x64`)** | Runs under normal non-admin user accounts |
| **Python Runtime** | **Python `3.10`–`3.15`** (`>= 3.10`, x64, stdlib only) | Zero third-party packages; supports `%LOCALAPPDATA%`, custom `C:\`, and `venv` |
| **End-User Machines** | **Zero Python needed** with standalone `wwrap.exe` | Grab a prebuilt release binary or freeze once with PyInstaller |

---

### 1.2 Step 1: Download and Verify Your Machine

1. Clone this repository (`git clone ...`) or extract the release ZIP into a folder such as `C:\tools\win-wrap`.
2. Verify your Windows environment under a normal non-admin user account by double-clicking **[RUN_ME.bat](RUN_ME.bat)** or running:

```powershell
python -B tests/test_win_sandbox.py
```

- **[RUN_ME.bat](RUN_ME.bat)** automatically discovers installed Python `3.10–3.15` runtimes (even off `PATH`) and writes temporary redacted reports (`win_sandbox_report_py<XY>.txt` / `win_sandbox_field_report_py<XY>.txt`); pass `--no-pause` in CI or scripts.
- Expect **`Result: PASS=202  FAIL=0  SKIP=0`** from the self-test suite **[tests/test_win_sandbox.py](tests/test_win_sandbox.py)** (which is also executed by the diagnostic runner **[run_win_sandbox_check.py](run_win_sandbox_check.py)**) and **`PASS=17  FAIL=0  SKIP=0`** from **[run_win_sandbox_field_test.py](run_win_sandbox_field_test.py)**.
- On Linux or macOS, `tests/test_win_sandbox.py` and `run_win_sandbox_check.py` print a `SKIP` notice and exit `0` cleanly.

---

### 1.3 Step 2: Pick an Install Method

#### Option A: Standard Package Install (`pip install .`)

```powershell
pip install .
```

Installs the `wwrap`, `win-wrap`, and `win-sandbox` CLI commands plus the `win_wrap` Python module (and backwards-compatible `win_sandbox` alias).

#### Option B: Portable Zero-Install (`PYTHONPATH=lib`)

Run directly from a cloned or extracted folder without installing globally:

```powershell
$env:PYTHONPATH = "lib"
python -m win_wrap --mem 256 --timeout 10 -- cmd.exe /c "echo ok"
```

#### Option C: Standalone Zero-Python `wwrap.exe` (For Non-Python Apps)

Download the prebuilt `wwrap.exe` bundle from **GitHub Releases**, or compile [lib/win_sandbox.py](lib/win_sandbox.py) once on a build machine using **PyInstaller `--onedir`** (recommended for fast startup) or **Nuitka `--standalone`**:

```powershell
# Recommended: fast startup (outputs dist\wwrap\wwrap.exe + sibling runtime files)
pip install pyinstaller
pyinstaller --onedir --clean --name wwrap lib/win_sandbox.py

# Alternative: compiled C/native standalone bundle via Nuitka
# python -m nuitka --standalone --output-filename=wwrap.exe lib/win_sandbox.py
```

> [!TIP]
> **Performance Tip (`--onedir` vs `--onefile` & Persistent Mode)**: Prefer `--onedir` (or Nuitka `--standalone`) over PyInstaller `--onefile`, because `--onefile` unpacks the bundled Python runtime into `%TEMP%` on every invocation and adds startup latency (use `--onefile` only if a single file matters more than startup speed). For high-frequency repeated calls, keep a single long-lived Python library host or **`wwrap.exe --mcp`** process running instead of spawning a fresh CLI process per command.

1. Ship the `dist\wwrap\` folder (`wwrap.exe` and its sibling files; see [WIN_SANDBOX.md §8](WIN_SANDBOX.md#8-post-optimization-empirical-results-windows-11-and-windows-10) for bundle size and warm latency benchmarks) inside your **C#, Rust, Go, C++, Node.js, or Electron** app folder. End users **do not need Python installed** to run native binaries or `wwrap.exe --mcp` (`run_sandboxed_process` + `get_sandbox_policy`). Prebuilt ZIP releases include `SHA256SUMS.txt` and GitHub build provenance attestations.
2. *(Optional for `.py` scripts or `run_sandboxed_python` on Python-less PCs)*: Extract Microsoft's official **Windows Embeddable Python** ZIP (`python-3.x-embed-amd64.zip`) next to `wwrap.exe` (e.g. `bin\py_embed\`) and pass it either on the CLI or via `--python` in `--mcp` mode:

```powershell
wwrap.exe --ro-bind C:\MyApp\bin\py_embed --bind C:\MyApp\job_scratch --cwd C:\MyApp\job_scratch -- C:\MyApp\bin\py_embed\python.exe -s -B -X utf8 C:\MyApp\scripts\task.py
```

---

### 1.4 Step 3: Core Options Explained Simply

| CLI Flag | Python Parameter | What It Does |
| :--- | :--- | :--- |
| `--ro-bind <dir>` | `read_dirs` | Grants **read-only** access to a host folder (writes/deletes denied; in shared mode, inherited `(OI)(CI)(RX)` stays cached until `--cleanup`—use `--isolate-session` for strict per-call revocation) |
| `--bind <dir>` | `write_dirs` | Grants **read + write** access to a host folder |
| `--cwd <dir>` | `cwd` | Existing working directory inside the sandbox (fail-closed `rc=125` if missing; omitted -> fresh auto-deleted scratch folder) |
| `--mem <MB>` | `memory_limit_mb` | RAM limit in MiB (`64`–`4096`, default `512`) |
| `--timeout <sec>` | `timeout` | Max runtime in seconds (`1`–`120`, default `30`) |
| `--max-procs <N>` | `max_processes` | Max concurrent child processes (`1`–`64`, default `2`; **set `2+` for `venv`**) |
| `--isolate-session` | `isolate_session=True` | Creates a disposable single-run AppContainer profile deleted right after exit |

> [!IMPORTANT]
> Always place `--` before your target command (`wwrap --mem 512 -- cmd.exe /c dir`) so sandbox flags stay separated from your command's arguments.

---

## Part 2: Everyday Python API and CLI Flags

### 2.1 Public Python Functions (`from win_wrap import ...`)

```python
from win_wrap import (
    __version__,            # "0.1.2"
    run_process_windows,    # Run any Windows .exe or command line
    run_python_windows,     # Run Python code via stdin (never written to disk)
    run_python_core,        # Adapter for core.run_python orchestrators
    probe,                  # Quick self-check returning (ok: bool, message: str)
    cleanup_sandbox,        # Sweep leftover temp dirs and orphaned session profiles
    describe_limits,        # Inspect effective clamped resource bounds
    is_supported,           # True on Windows hosts supporting AppContainer
    SandboxError,           # Validation / path guard error
    EXIT_TIMEOUT,           # 124
    EXIT_SANDBOX,           # 125
    EXIT_UNSUPPORTED,       # 126
)
```

*(Both `win_wrap` and `win_sandbox` expose identical symbols and limit bounds `64..4096 MiB`, `1..120 s`, `1..64 processes`; see [WIN_SANDBOX.md](WIN_SANDBOX.md) for all low-level constant names and Win32 details.)*

#### `run_process_windows(...) -> tuple[str, str, int]`

```python
stdout, stderr, rc = run_process_windows(
    cmd_args,               # List ["tool.exe", "--flag"] or Windows command string
    cwd=None,               # Writable folder (auto temp dir when None; rejects roots/%USERPROFILE%/UNC/symlinks)
    timeout=30,             # 1..120 seconds
    memory_limit_mb=512,    # 64..4096 MiB
    max_processes=2,        # 1..64 processes (use 2+ for venv)
    read_dirs=(),           # Extra read-only folders (e.g. sibling DLL folder for .exe targets)
    write_dirs=(),          # Extra writable folders
    env=None,               # Extra env vars merged onto clean minimal sandbox environment
    stdin_data=None,        # Optional str or bytes piped to stdin
    # Keyword-only parameters (*):
    profile_name=None,      # Optional custom AppContainer profile name
    isolate_session=False,  # Disposable per-run profile deleted immediately on exit
)
```

#### `run_python_windows(...) -> tuple[str, str, int]`

```python
# Parameters after `memory_limit_mb` are keyword-only (`*`) in the function signature.
stdout, stderr, rc = run_python_windows(
    code,                   # Python source string sent over stdin
    timeout=30,
    cwd=None,
    memory_limit_mb=512,
    # Keyword-only parameters (* — must be passed by name):
    python_exe=None,        # Custom python.exe or venv\Scripts\python.exe (Store stubs rejected)
    max_processes=2,
    read_dirs=(),
    write_dirs=(),
    env=None,
    path_map=None,          # Optional {"/virtual/dir": r"C:\host\dir"} path rewrite map
    profile_name=None,
    isolate_session=False,
)
```

> [!NOTE]
> Administrator-owned `C:\Python*` installs and `isolate_session=True` runs automatically reuse a user-owned runtime mirror cached in `%LOCALAPPDATA%\win_wrap\py_mirror` so no Admin rights are required. By default, global `Lib\site-packages` is excluded from the mirror for fast cold creation; set `WIN_WRAP_MIRROR_SITE_PACKAGES=1` if you need global third-party packages mirrored (or use a `venv`). For repeated `isolate_session=True` runs inside a long-lived Python host or `--mcp` server, an internal background pool pre-warms single-use profiles and retires used ones asynchronously (set `WIN_WRAP_DISABLE_SESSION_POOL=1` to disable pooling; see [WIN_SANDBOX.md](WIN_SANDBOX.md) for internals).

---

### 2.2 Terminal CLI Options

Invoke via `wwrap`, `win-wrap`, `win-sandbox`, `python -m win_wrap`, or standalone **`wwrap.exe`**:

| Flag | Parameter | Purpose |
| :--- | :--- | :--- |
| `--ro-bind <dir>` | `read_dirs` | Read-only folder access (repeatable; sets allowed read dirs in `--mcp`) |
| `--bind <dir>` | `write_dirs` | Read/write folder access (repeatable; sets allowed write dirs in `--mcp`) |
| `--cwd <dir>` | `cwd` | Existing sandbox working directory (returns `rc=125` if missing; auto-created temp dir only when omitted) |
| `--mem <MB>` | `memory_limit_mb` | Memory cap (`64..4096`, default `512`; `--mcp` ceiling) |
| `--timeout <sec>` | `timeout` | Time cap (`1..120`, default `30`; `--mcp` ceiling) |
| `--max-procs <N>` | `max_processes` | Process count cap (`1..64`, default `2`; `--mcp` ceiling) |
| `--env KEY=VALUE` | `env` | Explicit sandbox environment variable (repeatable) |
| `--python <path>` | `--mcp` Python exe | External `python.exe` for `run_sandboxed_python` in `--mcp` mode (required when running frozen `wwrap.exe --mcp`) |
| `--isolate-session` | `isolate_session=True` | One-shot disposable container profile (concurrency-safe via ancestor dedup & global NTFS DACL lock) |
| `--mcp` | MCP stdio server | Expose `run_sandboxed_python`, `run_sandboxed_process` & `get_sandbox_policy` over JSON-RPC 2.0 |
| `--cleanup` | `cleanup_sandbox()` | Sweep leftover temporary directories and orphaned session profiles |
| `-V`, `--version` | — | Print `win-wrap 0.1.2` and exit `0` |
| `-h`, `--help` | — | Print CLI help and exit `0` |

Invalid CLI flags, `--python` without `--mcp`, or missing `-- <command>` return exit code `2`. The CLI automatically forwards piped/redirected `stdin` (up to `MAX_CAPTURE_BYTES`, e.g. `echo print(1) | wwrap -- python -`, without hanging on `DEVNULL` or idle pipes) and emits UTF-8 on piped `stdout`/`stderr` even when `PYTHONUTF8`/`PYTHONIOENCODING` are unset. Optional runtime environment controls: `WIN_WRAP_MIRROR_SITE_PACKAGES=1` (include global `Lib\site-packages` in `py_mirror`) and `WIN_WRAP_DISABLE_SESSION_POOL=1` (disable background pre-warming for `isolate_session=True`).

---

## Part 3: Integration Recipes and 5 Practical Examples

### Integration Surfaces

1. **AI Agents (`--mcp`)**: Run `wwrap --mcp --ro-bind ... --bind ... --mem 512 --timeout 30 --max-procs 2` to enforce directory allowlists and resource caps over stdio JSON-RPC 2.0. Ready-to-copy JSON configs for **Claude Desktop**, **Cursor**, **VS Code**, **Windsurf**, and **Antigravity** are in [INTEGRATION_HOOKS_WIN.md](INTEGRATION_HOOKS_WIN.md).
2. **Non-Python Apps (`wwrap.exe`)**: Call `wwrap.exe` as a subprocess from **C#/.NET**, **Rust**, **Go**, **C++**, **Node.js/TypeScript**, or **VS Code `tasks.json`** with zero Python on target machines — full snippets are in [INTEGRATION_HOOKS_WIN.md](INTEGRATION_HOOKS_WIN.md).
3. **Orchestrator Drop-In (`run_python_core`)**: Add a 3-line `if os.name == "nt": return run_python_core(self, code, timeout=timeout)` guard in existing Python runners (see [INTEGRATION_HOOKS_WIN.md](INTEGRATION_HOOKS_WIN.md)).

### 5 Practical Examples

#### Recipe 1: Read Input Data Only, Write Results Only to Output

```python
from win_wrap import run_python_windows

code = """
import json, pathlib
data = json.loads(pathlib.Path(r'C:\\work\\data\\items.json').read_text())
pathlib.Path('summary.txt').write_text(f'count={len(data)}')
print('done')
"""

out, err, rc = run_python_windows(
    code,
    cwd=r"C:\work\out",
    read_dirs=[r"C:\work\data"],
    write_dirs=[r"C:\work\out"],
    timeout=15,
    memory_limit_mb=256,
)
```

#### Recipe 2: Native `.exe` with Companion `.dll` Files

By default, wrapped `.exe` programs can read their own executable file only. Bind their folder read-only when sibling DLLs or data files are needed:

```powershell
wwrap --ro-bind C:\tools\converter --bind C:\work\out --cwd C:\work\out -- C:\tools\converter\convert.exe in.bin out.bin
```

#### Recipe 3: Project Virtual Environment (`venv`)

```python
from win_wrap import run_python_windows

out, err, rc = run_python_windows(
    "import sys; print(sys.prefix)",
    python_exe=r"C:\work\myproj\.venv\Scripts\python.exe",
    max_processes=2,   # Required: Windows venv launcher spawns base python.exe
    timeout=20,
)
```

#### Recipe 4: Single-Use Disposable Container (`--isolate-session`)

```powershell
wwrap --isolate-session --bind C:\work\job42 --cwd C:\work\job42 --mem 256 --timeout 10 -- cmd.exe /c "dir > listing.txt"
```

#### Recipe 5: Virtual Path Remapping (`path_map`) for POSIX-Style Snippets

```python
from win_wrap import run_python_windows

out, err, rc = run_python_windows(
    'print(open("/agent/data/sample.txt").read())',
    read_dirs=[r"C:\work\dataset"],
    path_map={"/agent/data": r"C:\work\dataset"},
)
```

---

## Part 4: Exit Codes and Troubleshooting

| Code / Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| **`0`** | Completed cleanly | Normal execution |
| **`2`** | Invalid CLI arguments (for example, missing `--`) | Run `wwrap --help` to check syntax |
| **`101`** *(with `venv`)* | `max_processes=1` blocked the `venv` launcher from starting base Python | Set `--max-procs 2` or `max_processes=2` (or higher) |
| **`124`** (`EXIT_TIMEOUT`) | Script exceeded `--timeout` and was terminated | Raise `--timeout` (up to `120`) or optimize target code |
| **`125`** (`EXIT_SANDBOX`) | Path/setup validation refused launch (nonexistent explicit `--cwd`, `--cwd` exceeding `MAX_PATH` / Win32 `error 267`, blocked root like `C:\` or `%USERPROFILE%`, `\??\` / `\\.\` / `\\?\Volume` prefix, drive-relative `C:foo`, NTFS ADS `:stream`, UNC path, symlink, Microsoft Store Python stub, frozen `wwrap.exe` calling Python without `--python`, or nested sandbox) | Create `--cwd` first (within `MAX_PATH`) or omit it (long paths `> 260` chars work in `--bind`/`--ro-bind` when `LongPathsEnabled=1`), avoid ADS/device prefixes/symlinks, use standard `python.org` Python (or `--python` with frozen `wwrap.exe --mcp`) |
| **`126`** (`EXIT_UNSUPPORTED`) | Running on a non-Windows OS | Run on Windows 10 or Windows 11 (x64) |
| **Native `.exe` missing DLL / `0xC0000142` error (`0xC0000135` / `0xC0000142`)** | Either target binary needs sibling `.dll` files in its install folder, or (if already bound and `0xC0000142`) it links `USER32.dll`/`SHELL32.dll` (`WinSta0`, e.g. `node.exe` as a guest or GUI apps) | Add `--ro-bind <folder_containing_exe>` for missing sibling DLLs; for `USER32.dll`-linked binaries like `node.exe`, use Node.js as an **external host** calling `wwrap` / `--mcp` rather than as an AppContainer guest |
| **Interactive GUI tool / profile- or WMI-dependent `powershell.exe` / `platform.system()` fails** | Desktop handles, UI libraries, user profiles, and WMI are restricted under `0xFF` (especially on Windows 10, even if non-interactive `powershell.exe -NoProfile` or `platform.system()` succeeds on newer Windows 11 / Python 3.13+ builds) | Prefer console tools (`python.exe`, `cmd.exe`, `curl.exe`) and `os.name` / `sys.platform` for portable reliability |
| **Windows `tar.exe -czf` (`bsdtar`) fails with `GetDiskFreeSpace failed: 5`** | `bsdtar` calls `GetDiskFreeSpaceW` on the volume root (`C:\`) when archiving from `Downloads` or `%USERPROFILE%` subpaths inside AppContainer | Use Python's stdlib `tarfile` / `zipfile` to create archives inside the sandbox (`tar.exe -tzf` listing works reliably) |
| **Slow very first `isolate_session` Python run** | First-time user-owned runtime mirror creation (`Lib\site-packages` is excluded by default for speed; `WIN_WRAP_MIRROR_SITE_PACKAGES=1` copies global packages) | Wait once for the one-time mirror cache; future runs reuse it cleanly |
| **Leftover temp folders after sudden crash** | Host killed forcefully before `finally` cleanup | Run `wwrap --cleanup` or `win_wrap.cleanup_sandbox()` |
