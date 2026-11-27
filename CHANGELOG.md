[English](CHANGELOG.md) | [Arabic version](CHANGELOG.ar.md) · [Home](README.md) · [Beginner & API Manual](USAGE.md) · [Security Policy](SECURITY.md)

# Changelog

### Notable changes to `Win-wrap`, following Keep a Changelog and Semantic Versioning.

---

## `[0.1.1]` - 2026-11-27

Security hardening & CI maintenance release for **`Win-wrap`** (`wwrap`), zero external dependencies.

### Security & Fixes

- **Strict MCP `command[0]` & PE (`MZ`) allowlist (`run_sandboxed_process`)**: validates `command[0]` before any ACL grant, requiring a valid Windows PE header (`b"MZ"`), rejecting executables inside writable roots (`rw_roots` / `write_dirs` / `cwd`) unless explicitly allowed read-only by the operator (`--ro-bind`), and restricting `command[0]` plus all derived `_exe_roots()` strictly to trusted Windows system directories (`SystemRoot\System32`, `SystemRoot\SysWOW64`, direct `SystemRoot`), operator `--ro-bind` roots, or operator-trusted Python roots (`--python` / host Python).
- **Forged `pyvenv.cfg` defense-in-depth**: `_python_roots()` rejects symlink/junction `pyvenv.cfg` and `home` paths, validates raw paths (`\??\`, `ADS`, `C:foo`), requires `home` to contain a valid Python PE binary (`b"MZ"`), and enforces `_allowed_exe_roots` in MCP mode so a crafted `pyvenv.cfg` pointing `home` to a sensitive `%USERPROFILE%` folder is rejected (`rc=125` / `Invalid arguments`) before any NTFS ACL mutation.
- **Shared-mode ACL rollback on launch failure**: `_AclManager` records newly modified ACEs (`newly_granted`) and rolls them back immediately (`rollback_newly_granted()`) whenever launch fails (`CreateProcessW` or setup error), preventing orphaned host ACEs even when `isolate_session=False`.
- **Fail-closed protected roots (`GetWindowsDirectoryW`)**: `_cached_env_dirs()` recovers `SystemRoot` via Win32 `GetWindowsDirectoryW` (39 bound Win32 functions) when `SystemRoot`/`windir` are absent from the environment, and raises `SandboxError` (fail-closed) whenever `USERPROFILE` or `SystemRoot` cannot be determined.
- **Security regression tests & GitHub Actions CI**: added 8 unit and live MCP exploitation regression checks (**`196/196`** total in [run_win_sandbox_check.py](run_win_sandbox_check.py)), relaxed shared-runner cloud CI latency ceilings (`7a`/`7b`) while preserving strict local caps (`< 100ms` / `< 500ms`), and upgraded GitHub Actions to `actions/checkout@v6`, `actions/setup-python@v6`, and `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: true`.

### Verified `0.1.1` Cross-OS Matrix (Non-Admin User Accounts)

| Verified Environment | Verified Score | Key Telemetry |
| :--- | :--- | :--- |
| **Windows 11 (`x64`, `Python 3.13.15`, `%LOCALAPPDATA%`)** | **`196/196`** + **`17/17`** (`14.0s`) | MCP burst **`25.72 calls/s`** (`0.778s`, `12.24 MB` private); `4` parallel workers `96.32 ms`; `cmd.exe` shared `25.64 ms` / iso `37.53 ms` |
| **Windows 10 (`x64`, 7 installs across 5 versions: `3.10.11`, `3.11.9`, `3.12.10` ×2, `3.14.10`, `3.15.2` ×2)** | **`196/196`** (`33–35s`) + **`17/17`** (`17.5–19.3s`) | All 14 reports (`7` check + `7` field) `0` failures across custom `C:\` & `pymanager`; `7a` `+25.9–27.9 ms`, `7b cmd` `+37.6–40.5 ms`, `7b Py` `+43.8–50.1 ms` warm; MCP **`11.05–16.31 calls/s`** (`9.98–12.71 MB` private); CLI `221.78–278.48 ms` |

---

## `[0.1.0]` - 2026-11-23

First public Beta release of **`Win-wrap`** (`wwrap`) with backward-compatible `win_sandbox` APIs.

### Added

- **Zero-dependency Windows kernel engine**: native `ctypes` calls (`kernel32`, `advapi32`, `userenv`, 38 bound functions) combining zero-capability AppContainer tokens, restricted Job Objects, least-privilege NTFS DACLs with ancestor deduplication and unified global `WAIT_ABANDONED`-safe Win32 Named Mutex locking (`Local\WinWrapAclGlobal`) eliminating concurrent lost-update and parent-child `(OI)(CI)` inheritance races, strict 3-handle stdio filtering, `WaitForSingleObject` + `TerminateJobObject` + `CancelIoEx` exception-safe pipe cleanup, raw pre-normalization rejection (`rc=125`) of `\??\`, `\\.\`, `\\?\UNC\`, `\\?\Volume`, drive-relative (`C:foo`), and NTFS Alternate Data Streams (`ADS`, `:stream`), fail-closed nonexistent `--cwd` rejection (`rc=125`), and NTFS directory junction detection (`FILE_ATTRIBUTE_REPARSE_POINT = 0x0400`).
- **Dual package surface, CLI ergonomics & standalone packaging**: `win_wrap` (`win-wrap`, `wwrap`) with non-mutating `sys.path` import and backward-compatible `win_sandbox` (`import win_sandbox`, `python -m win_sandbox`, `win-sandbox`), lazy stdlib imports for faster CLI startup, non-hanging piped `stdin` forwarding (`GetFileType` + `PeekNamedPipe`), automatic UTF-8 stdout/stderr encoding on piped CLI streams without requiring `PYTHONUTF8`/`PYTHONIOENCODING`, context-aware `0xC0000135` / `0xC0000142` diagnostic hints (distinguishing missing `--ro-bind` from already-bound `USER32.dll`/`WinSta0` AppContainer incompatibilities such as `node.exe` as a guest), synchronized Python `3.10–3.15` / Windows `10–11` classifiers, and verified PyInstaller `--onedir` (`17.17 MiB`, `53` files, `~140 ms` warm from a Python-less `.NET 10` host) / Nuitka `--standalone` freeze compatibility into standalone `wwrap.exe`.
- **Built-in JSON-RPC 2.0 MCP stdio server (`--mcp`)**: exposes `run_sandboxed_python`, `run_sandboxed_process` (`oneOf` string-array or string `command` schema), and read-only `get_sandbox_policy` (active `python_available`, roots, defaults, and ceilings, excluding `env`), with `duration_ms` and `sandbox_error` telemetry fields alongside `isError`, explicit `--python <path>` support for frozen `wwrap.exe --mcp` (hiding `run_sandboxed_python` and failing closed with `rc=125` + `sandbox_error: true` when frozen without `--python`), default-deny policy unless `--ro-bind` / `--bind` are supplied, unified `_canonical` DOS 8.3 / raw-path (`\??\`, `ADS`, `C:foo`) / junction validation, unbypassable `--mem` / `--timeout` / `--max-procs` ceilings, and recommended `--isolate-session` per-call isolation (plus automatic one-shot shared `_PROFILE` recovery on external `--cleanup` `Win32 error 2` and a diagnostic hint on `venv` `rc=101` with `max_processes=1`).
- **Smart interpreter discovery, lean `py_mirror`, ephemeral pool & fast paths**: handles user `%LOCALAPPDATA%` (`pymanager`) installs, administrator-owned `C:\` installs via lean `%LOCALAPPDATA%\win_wrap\py_mirror` (`Lib\site-packages` excluded by default, opt-in via `WIN_WRAP_MIRROR_SITE_PACKAGES=1`, with preserved `Lib\__pycache__` timestamps), virtual environments (`venv` via pre-pinned refcounts, `_AclPathLock`-coordinated `os.replace`, and cross-process locked crash-recoverable `pyvenv.cfg` backups under `STATE_DIR\venv_cfg_backups`), background single-use `isolate_session` profile pool (`WIN_WRAP_DISABLE_SESSION_POOL=1` opt-out, unified `_RECORDS_IO_LOCK` discipline, synchronous host ACE revocation & `cleanup_sandbox`/`atexit` drain), `_ENV_DIRS_CACHE` / `_GRANTED` / `_EXE_RESOLVE_CACHE` / inline small-stdin pipe write fast paths, clean general `_base_env` (scientific-stack env defaults scoped to `run_python_core`), and CPython 3.14/3.15 realpath warning filtering.
- **Persistent state tracking & verification runners**: `STATE_DIR` under `%LOCALAPPDATA%\win_wrap` (`%TEMP%` fallback), `cleanup_sandbox` recovery, [run_win_sandbox_check.py](run_win_sandbox_check.py) (188 checks), [run_win_sandbox_field_test.py](run_win_sandbox_field_test.py) (17 scenarios), and smart zero-PATH [RUN_ME.bat](RUN_ME.bat) (`--all-pythons`, `--no-pause`).
- **Governance & full bilingual docs**: MIT `LICENSE`, CI workflows, issue/PR templates, and 14 paired English/Arabic docs with visual RTL/LTR layout (including Node.js, C#, Go, Rust, and C++ `CreateProcessW` examples).

### Known Boundaries & Verified Matrix Notes

| Verified Environment (Non-Admin User Account) | Verified Score | Key Notes |
| :--- | :--- | :--- |
| **Windows 11 (`x64`, `Python 3.13.15`, `%LOCALAPPDATA%`)** | **`188/188`** + **`17/17`** (`13.4s`) | `30/30` 4-thread `venv` & `12/12` Arabic nested `.venv` `isolate_session` stress with `0` leaked SIDs; `4` parallel workers `79.5ms`; `24.79 calls/s` (`--mcp`, `11.79 MB` private); `wwrap.exe --onedir` `17.17 MiB` / `~140 ms` warm from `.NET 10`; Node.js v24 verified as external `--mcp` host (`node.exe` guest hits `0xC0000142` via `USER32.dll`) |
| **Windows 10 (`x64`, 7 installs `3.10.11–3.15.2`, prior run)** | **`165/165`** (`26–32s`) + **`17/17`** (`21.0–23.6s`) | All custom `C:\` installs and `%LOCALAPPDATA%` `pymanager` (`3.15.2`) verified via `py_mirror` and warm fast paths |

- Windows virtual environments (`venv`) require `max_processes >= 2` because `venvlauncher.exe` spawns the base interpreter (`max_processes=1` returns `rc=101`).
- User-mode AppContainer isolation excludes host kernel CVEs and shared-hardware timing channels (see [SECURITY.md](SECURITY.md)).
