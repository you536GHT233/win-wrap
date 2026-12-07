[English](README.md) | [Arabic version](README.ar.md) · [Usage Manual](USAGE.md) · [MCP & Multi-Language Hooks](INTEGRATION_HOOKS_WIN.md) · [Technical Architecture](WIN_SANDBOX.md) · [Security Policy](SECURITY.md)

# Win-wrap (`wwrap`) v0.1.2

### Run Windows executables, Python scripts, and AI agent tools with bounded user-mode permissions — zero external dependencies, no Docker, no VM, and no Administrator rights.

Inspired by Linux [`bubblewrap` (`bwrap`)](https://github.com/containers/bubblewrap), **`Win-wrap`** confines child processes on **Windows 10 and Windows 11 (x64)** using only Python's standard library (`>= 3.10`) and built-in Windows kernel controls (AppContainer, scoped NTFS permissions, and Job Objects).

---

## Contents

- [Choose Your Mode](#choose-your-mode)
- [How Win-wrap Fits on Windows](#how-win-wrap-fits-on-windows)
- [Install](#install)
- [Quick Start](#quick-start)
- [Use Cases](#use-cases)
- [How Isolation Works](#how-isolation-works)
- [Testing on Windows 10 and 11](#testing-on-windows-10-and-11)
- [Roadmap](#roadmap)
- [Documentation Map](#documentation-map)

---

## Choose Your Mode

| Goal | Integration Mode | Entry Point | End-User Needs Python? |
| :--- | :--- | :--- | :---: |
| Confine `.exe` tools, scripts, or CI steps from terminal | **1. Standalone CLI** | `wwrap --bind C:\out -- cmd.exe /c ...` | Yes (host running CLI) |
| Run plugins, evaluators, or graders from Python code | **2. Python Library** | `from win_wrap import run_python_windows` | Yes (host app env) |
| Give AI agents bounded Python/process execution | **3. Built-in MCP Server** | `wwrap --mcp --isolate-session --bind C:\scratch` | Yes (or via `wwrap.exe`) |
| Bundle Windows confinement into C#, Rust, Go, C++, or Node.js apps | **4. Standalone `wwrap.exe`** | Download from GitHub Releases (with `SHA256SUMS.txt` & build attestation) | **No — zero Python needed** |

---

## How Win-wrap Fits on Windows

- **Pure Python Stdlib, Zero Dependencies**: Runs directly on Windows `ctypes` (`kernel32`, `advapi32`, `userenv` — 39 bound Win32 functions) with zero third-party packages, no Docker daemon, no Hyper-V/WSL2 VM, and no background service.
- **Windows 10 & 11 (`x64`) Without Administrator Setup**: Works out of the box under standard non-admin user accounts (no UAC elevation required), automatically mirroring read-only Python runtimes when `C:\Python*` lacks non-admin ACL edit rights.
- **Built-in AI Agent MCP Server (`--mcp`)**: Ships a ready-to-use stdio JSON-RPC 2.0 server with default-deny directory rules, longest-prefix executable guards, and operator-enforced memory/time/process ceilings.
- **Standalone Zero-Python `wwrap.exe`**: Freezes cleanly into a portable PyInstaller `--onedir` or Nuitka `--standalone` bundle for C#, Rust, Go, C++, Node.js, and Electron host apps, published on GitHub Releases with `SHA256SUMS.txt` and SLSA provenance attestations.

---

## Install

- **Python CLI & Library** (`Python 3.10–3.15` on Windows 10/11 x64):

```powershell
pip install .
```

- **Portable Mode (Zero Install)**: Set `$env:PYTHONPATH = "lib"` and run `python -m win_wrap ...` directly without global installation.
- **Zero-Python Standalone Binary (`wwrap.exe`)**: Download the prebuilt `--onedir` ZIP + `SHA256SUMS.txt` from **GitHub Releases** (or freeze [lib/win_sandbox.py](lib/win_sandbox.py) once on a build machine with `pyinstaller --onedir --clean --name wwrap lib/win_sandbox.py` or Nuitka `--standalone`; see [USAGE.md](USAGE.md)).

---

## Quick Start

### 1. Terminal CLI (`wwrap`)

```powershell
# Read C:\work\input (read-only), write ONLY to C:\work\scratch, 512 MB RAM, 10s limit
wwrap --ro-bind C:\work\input --bind C:\work\scratch --cwd C:\work\scratch --mem 512 --timeout 10 -- python C:\work\input\script.py

# Disposable one-shot container (--isolate-session) deleted immediately after exit
win-wrap --isolate-session --bind C:\work\out --cwd C:\work\out --mem 256 --timeout 5 -- cmd.exe /c "echo done > out.txt"
```

### 2. Python Library (`import win_wrap`)

```python
from win_wrap import run_python_windows, run_process_windows

# Run Python code via stdin (source stays in memory)
stdout, stderr, rc = run_python_windows(
    "import os; print('isolated pid:', os.getpid())",
    timeout=15,
    memory_limit_mb=512,
    max_processes=2,
)

# Run any Windows executable in a disposable one-shot AppContainer
stdout, stderr, rc = run_process_windows(
    ["cmd.exe", "/c", "ver"],
    timeout=10,
    memory_limit_mb=256,
    max_processes=1,
    isolate_session=True,
)
```

> [!NOTE]
> When wrapping a Python virtual environment (`venv\Scripts\python.exe`), set `max_processes >= 2` (`--max-procs 2`) because the Windows `venv` launcher spawns the base interpreter as a child process (`max_processes=1` returns exit code `101`).

### 3. Built-in AI Agent MCP Server (`--mcp`)

```powershell
wwrap --mcp --isolate-session --ro-bind C:\work\input --bind C:\work\scratch --cwd C:\work\scratch --mem 512 --timeout 30 --max-procs 2
```

Exposes `run_sandboxed_python`, `run_sandboxed_process`, and `get_sandbox_policy` over stdio JSON-RPC 2.0 while enforcing operator directory allowlists and resource ceilings (`--isolate-session` is strongly recommended and will become the default for `--mcp` in `v0.2.0`; when running frozen `wwrap.exe --mcp`, pass `--python <path>` to enable `run_sandboxed_python`). See [INTEGRATION_HOOKS_WIN.md](INTEGRATION_HOOKS_WIN.md) for copy-paste **Claude Desktop**, **Cursor**, **VS Code**, **Windsurf**, and **Antigravity** configurations plus C#/Rust/Go/C++/Node.js examples.

---

## Use Cases

- **AI Agents & MCP Hosts (`wwrap --mcp`)**: confine LLM-generated scripts and commands with operator-enforced folder rules and hard memory/time caps. Keep a persistent `--mcp` or Python host process alive for repeated calls instead of spawning a fresh CLI process per command.
- **Bundling Inside Non-Python Apps (`wwrap.exe`)**: ship a standalone `--onedir` or Nuitka bundle with C#, Rust, Go, C++, Node.js, or Electron desktop apps without requiring Python on end-user machines.
- **Python Plugins & Automated Graders (`import win_wrap`)**: isolate evaluator scripts and data processors inline with low warm overhead and a pre-warmed `isolate_session` pool.
- **Terminal, Automation & CI (`wwrap` / `win-wrap`)**: wrap compilers, formatters, archives, or CLI utilities cleanly under standard non-admin user accounts.
- **Isolated Inspection of Unfamiliar Scripts**: run unfamiliar scripts with bounded user-mode filesystem permissions, zero network access (AppContainer), and strict resource/time caps (see [SECURITY.md](SECURITY.md) for threat-model boundaries).

For full multi-binary latency, memory, and cross-OS throughput benchmarks across Windows 10 and Windows 11, see **[WIN_SANDBOX.md §8](WIN_SANDBOX.md#8-post-optimization-empirical-results-windows-11-and-windows-10)**.

---

## How Isolation Works

Unlike Linux `bubblewrap` (which uses POSIX namespaces), **`Win-wrap`** maps practical workflow isolation directly onto standard Windows kernel mechanisms:

1. **No Network by Default**: Launches inside a zero-capability Windows **AppContainer**, causing the kernel and Windows Filtering Platform (WFP) to block outbound, LAN, and loopback sockets.
2. **Bounded Filesystem & Registry**: Denies `%USERPROFILE%`, drive roots, system paths, UNC paths, and symlinks/junctions; grants read (`--ro-bind`) or write (`--bind`) only on explicitly requested folders, with automatic user-owned runtime mirroring (`py_mirror`) when host Python installs under `C:\` lack non-admin ACL edit rights. Registry writes stay isolated to the container's virtual hive.
3. **Resource & Tree Limits**: Binds suspended processes to a **Job Object** before resuming execution, capping committed RAM (`--mem`), concurrent processes (`--max-procs`), and wall-clock/CPU time (`--timeout`) with deterministic tree termination on exit or timeout.
4. **UI & Handle Isolation**: Restricts inherited handles to only the 3 stdio pipes and blocks desktop/clipboard/window message access (interactive GUI tools and profile/UI/WMI-dependent PowerShell commands are unsupported under `0xFF`, especially on Windows 10; standard console binaries work reliably).

For full Win32 struct layouts, ACL bitmasks (`0xFF`, `0x001200A9`, `0x001301FF`), SID mechanics, `py_mirror` internals, and full 8-environment benchmarks, see **[WIN_SANDBOX.md](WIN_SANDBOX.md)** and **[SECURITY.md](SECURITY.md)**.

---

## Testing on Windows 10 and 11

> [!IMPORTANT]
> The self-test suite is **[tests/test_win_sandbox.py](tests/test_win_sandbox.py)** (**`202`** checks in `v0.1.2`, invoked via `python -B tests/test_win_sandbox.py`, **not `unittest discover`**). **[run_win_sandbox_check.py](run_win_sandbox_check.py)** is the diagnostic runner that collects host diagnostics, executes `tests/test_win_sandbox.py`, and writes a redacted per-version report. Live confinement tests require **Windows 10 or Windows 11 (x64)**; on Linux or macOS, both scripts print a `SKIP` notice and exit `0`.

```powershell
# Self-test suite (202 checks: ABI/mocked kernel + live OS confinement & MCP)
python -B tests/test_win_sandbox.py

# Diagnostic runner (host telemetry + executes tests/test_win_sandbox.py + writes redacted report)
python -B run_win_sandbox_check.py

# Real-world 17-scenario field & benchmark suite
python -B run_win_sandbox_field_test.py
```

Or double-click **[RUN_ME.bat](RUN_ME.bat)** (pass `--no-pause` in CI or scripts) to auto-discover installed Python `3.10–3.15` runtimes on Windows (even off `PATH`) and run both verification suites sequentially. Full cross-OS verification matrices are documented in **[WIN_SANDBOX.md §8](WIN_SANDBOX.md#8-post-optimization-empirical-results-windows-11-and-windows-10)**. Provided "AS IS" under the [MIT License](LICENSE).

---

## Roadmap

- **`v0.2.0` (Next Minor Release — Confinement & Ergonomics)**:
  - **Opt-in Interactive / PowerShell / GUI Mode**: Explicit flags to relax `JOB_OBJECT_UILIMIT_ALL` (`0xFF`) or attach a ConPTY (`--pty`) for interactive console tools and PowerShell workflows.
  - **Stricter Isolation Profiles (`--lpac`)**: Support for Less Privileged AppContainer profiles to further reduce default `ALL APPLICATION PACKAGES` read visibility on Windows 10/11.
  - **Secure-by-Default `--mcp` Isolation**: Make `--isolate-session` the default in `--mcp` mode (with an explicit `--shared-session` opt-in).
  - **Deeper Win32 Kernel Hardening & Structured API**: Support `PROC_THREAD_ATTRIBUTE_JOB_LIST`, `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`, and `CHILD_PROCESS_POLICY`, plus an optional structured result object alongside the backward-compatible tuple API.
- **`v0.3.0` (Architectural Refactor)**:
  - **Internal Package Modularization**: Split `lib/win_sandbox.py` internally into 7 focused modules under the `win_wrap` package (`ctypes`/Win32, ACL, mirror, MCP, CLI, execution, path guards) while preserving `lib/win_sandbox.py` as a 100% backward-compatible re-export facade with zero external dependencies.

---

## Documentation Map

| Guide (English) | Arabic | Contents |
| :--- | :--- | :--- |
| [README.md](README.md) | [README.ar.md](README.ar.md) | Overview, quick start, install options, roadmap, and testing entry points |
| [USAGE.md](USAGE.md) | [USAGE.ar.md](USAGE.ar.md) | Step-by-step usage manual, `wwrap.exe` packaging, API/CLI flags, 5 recipes, troubleshooting |
| [INTEGRATION_HOOKS_WIN.md](INTEGRATION_HOOKS_WIN.md) | [INTEGRATION_HOOKS_WIN.ar.md](INTEGRATION_HOOKS_WIN.ar.md) | MCP client JSON configs & C#/Rust/Go/C++/Node.js integration snippets |
| [WIN_SANDBOX.md](WIN_SANDBOX.md) | [WIN_SANDBOX.ar.md](WIN_SANDBOX.ar.md) | Deep Win32 architecture, hex ACL masks, `py_mirror` internals, Single Source of Truth benchmarks (§8) |
| [SECURITY.md](SECURITY.md) | [SECURITY.ar.md](SECURITY.ar.md) | Supported versions, structured threat model, boundaries, private vulnerability reporting |
| [CONTRIBUTING.md](CONTRIBUTING.md) | [CONTRIBUTING.ar.md](CONTRIBUTING.ar.md) | Contributor rules, fail-closed checks, PR workflow |
| [CHANGELOG.md](CHANGELOG.md) | [CHANGELOG.ar.md](CHANGELOG.ar.md) | Release history and verified compatibility notes (`0.1.2`) |
