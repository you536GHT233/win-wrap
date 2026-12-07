[English](CHANGELOG.md) | [Arabic version](CHANGELOG.ar.md) · [Home](README.md) · [Beginner & API Manual](USAGE.md) · [Security Policy](SECURITY.md)

# Changelog

### Notable changes to `Win-wrap`, following Keep a Changelog and Semantic Versioning.

---

## `[0.1.2]` - 2026-12-07

Security patch, test-runner resilience, CI/release automation, packaging cleanup, and documentation unification release for **`Win-wrap`** (`wwrap`) — strictly backward-compatible, zero external dependencies, 39 bound Win32 functions.

### Security & MCP Protocol

- **Longest-prefix `command[0]` guard with fail-closed tie-breaker (`_mcp_validate_command`)**: evaluates overlapping `--ro-bind` and writable (`--bind` / `write_dirs` / `cwd`) roots by deepest canonical matching prefix rather than flat membership. If the deepest matching root is writable—or if a writable root and a read-only root tie at the exact same depth (`max_writable_depth >= max_ro_depth`)—execution is rejected before any ACL mutation. This closes the nested-scratch bypass in Cursor/VS Code configs (`--ro-bind ${workspaceFolder}` + `--bind ${workspaceFolder}\.sandbox_scratch`) while still permitting an explicit `--ro-bind` subdir nested inside a writable parent.
- **One-time `--mcp` shared-mode warning on `stderr`**: when `--mcp` starts without `--isolate-session`, prints a single startup warning to `stderr` (never `stdout`) advising that read-only ACEs persist until `wwrap --cleanup` and recommending `--isolate-session` (which will become the `--mcp` default in `v0.2.0`).
- **MCP `2025-06-18` JSON-RPC batch rejection**: tracks the negotiated session protocol version in `_mcp_serve` and rejects JSON-RPC batch arrays (`isinstance(msg, list)`) with standard `-32600` (`Invalid Request`) when `2025-06-18` (or newer) is negotiated, while preserving batching on legacy `2025-03-26` / `2024-11-05` sessions.

### Testing, CI, Releases & Packaging

- **6 new regression checks (`202` total in [tests/test_win_sandbox.py](tests/test_win_sandbox.py))**: 3 longest-prefix `command[0]` tests (nested writable in RO -> rejected; nested RO in writable -> allowed; same-dir tie -> rejected), shared-mode `stderr` warning + clean `stdout` check, `2025-06-18` batch rejection check, and live Part B scenario `4g)` verifying that a junction created inside `--bind` pointing to `%USERPROFILE%` does not cause `SetNamedSecurityInfoW` ACL inheritance to propagate into `%USERPROFILE%` on subsequent runs.
- **Resilient Part B / Part B-MCP execution**: wrapped live setup (including `%USERPROFILE%` canary creation) and every live scenario block in `try/except` so unexpected environmental errors record clear `FAIL` entries and `tests/test_win_sandbox.py` always completes with `Result: PASS=... FAIL=... SKIP=...` instead of aborting with a traceback.
- **Expanded CI & automated `wwrap.exe` Releases**: extended [.github/workflows/ci.yml](.github/workflows/ci.yml) to test across both `windows-2022` and `windows-latest` and run [run_win_sandbox_field_test.py](run_win_sandbox_field_test.py) (`17` scenarios); added [.github/workflows/release.yml](.github/workflows/release.yml) on `v*` tags to freeze standalone `wwrap.exe` (`--onedir`), package ZIP + `SHA256SUMS.txt`, generate build provenance attestations via `actions/attest@v4`, and publish GitHub Releases automatically.
- **PEP 639 packaging cleanup**: updated [pyproject.toml](pyproject.toml) to `setuptools>=77.0.0`, `license = "MIT"`, and `license-files = ["LICENSE"]` (removing the deprecated `License ::` classifier), and reduced [setup.py](setup.py) to a minimal shim to eliminate duplicated metadata.
- **Unified EN/AR documentation**: aligned all 14 docs on `39` Win32 functions, explicit distinction between [tests/test_win_sandbox.py](tests/test_win_sandbox.py) (`202` checks) and diagnostic runner [run_win_sandbox_check.py](run_win_sandbox_check.py), keyword-only `*` signatures in `USAGE`, Single Source of Truth benchmarks in [WIN_SANDBOX.md §8](WIN_SANDBOX.md#8-post-optimization-empirical-results-windows-11-and-windows-10), restructured `SECURITY` / `WIN_SANDBOX §5` readability, and the updated `v0.2.0` / `v0.3.0` roadmap.

---

## `[0.1.1]` - 2026-11-27

Security hardening & CI maintenance release for **`Win-wrap`** (`wwrap`), zero external dependencies.

### Security & Fixes

- **Strict MCP `command[0]` & PE (`MZ`) allowlist (`run_sandboxed_process`)**: validates `command[0]` before any ACL grant, requiring a valid Windows PE header (`b"MZ"`), rejecting executables inside writable roots (`rw_roots` / `write_dirs` / `cwd`) unless explicitly allowed read-only by the operator (`--ro-bind`), and restricting `command[0]` plus all derived `_exe_roots()` strictly to trusted Windows system directories (`SystemRoot\System32`, `SystemRoot\SysWOW64`, direct `SystemRoot`), operator `--ro-bind` roots, or operator-trusted Python roots (`--python` / host Python).
- **Forged `pyvenv.cfg` defense-in-depth**: `_python_roots()` rejects symlink/junction `pyvenv.cfg` and `home` paths, validates raw paths (`\??\`, `ADS`, `C:foo`), requires `home` to contain a valid Python PE binary (`b"MZ"`), and enforces `_allowed_exe_roots` in MCP mode so a crafted `pyvenv.cfg` pointing `home` to a sensitive `%USERPROFILE%` folder is rejected (`rc=125` / `Invalid arguments`) before any NTFS ACL mutation.
- **Shared-mode ACL rollback on launch failure**: `_AclManager` records newly modified ACEs (`newly_granted`) and rolls them back immediately (`rollback_newly_granted()`) whenever launch fails (`CreateProcessW` or setup error), preventing orphaned host ACEs even when `isolate_session=False`.
- **Fail-closed protected roots (`GetWindowsDirectoryW`)**: `_cached_env_dirs()` recovers `SystemRoot` via Win32 `GetWindowsDirectoryW` (39 bound Win32 functions) when `SystemRoot`/`windir` are absent from the environment, and raises `SandboxError` (fail-closed) whenever `USERPROFILE` or `SystemRoot` cannot be determined.
- **Security regression tests & GitHub Actions CI**: added 8 unit and live MCP exploitation regression checks (**`196/196`** total in [tests/test_win_sandbox.py](tests/test_win_sandbox.py), executed via [run_win_sandbox_check.py](run_win_sandbox_check.py)), relaxed shared-runner cloud CI latency ceilings (`7a`/`7b`) while preserving strict local caps (`< 100ms` / `< 500ms`), and upgraded GitHub Actions to `actions/checkout@v6`, `actions/setup-python@v6`, and `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: true`.

### Verified `0.1.1` Cross-OS Matrix (Non-Admin User Accounts)

Verified **`196/196`** + **`17/17`** across **Windows 11 (`x64`, `Python 3.13.15`)** and **7 Windows 10 (`x64`) installs (`3.10.11`–`3.15.2`)** — see **[WIN_SANDBOX.md §8](WIN_SANDBOX.md#8-post-optimization-empirical-results-windows-11-and-windows-10)** for the complete benchmark tables.

---

## `[0.1.0]` - 2026-11-23

First public Beta release of **`Win-wrap`** (`wwrap`) with backward-compatible `win_sandbox` APIs.

### Added

- **Zero-dependency Windows kernel engine**: native `ctypes` calls (`kernel32`, `advapi32`, `userenv`, expanded to 39 bound functions in `0.1.1+`) combining zero-capability AppContainer tokens, restricted Job Objects, least-privilege NTFS DACLs with ancestor deduplication and unified global `WAIT_ABANDONED`-safe Win32 Named Mutex locking (`Local\WinWrapAclGlobal`) eliminating concurrent lost-update and parent-child `(OI)(CI)` inheritance races, strict 3-handle stdio filtering, `WaitForSingleObject` + `TerminateJobObject` + `CancelIoEx` exception-safe pipe cleanup, raw pre-normalization rejection (`rc=125`) of `\??\`, `\\.\`, `\\?\UNC\`, `\\?\Volume`, drive-relative (`C:foo`), and NTFS Alternate Data Streams (`ADS`, `:stream`), fail-closed nonexistent `--cwd` rejection (`rc=125`), and NTFS directory junction detection (`FILE_ATTRIBUTE_REPARSE_POINT = 0x0400`).
- **Dual package surface, CLI ergonomics & standalone packaging**: `win_wrap` (`win-wrap`, `wwrap`) with non-mutating `sys.path` import and backward-compatible `win_sandbox` (`import win_sandbox`, `python -m win_sandbox`, `win-sandbox`), lazy stdlib imports for faster CLI startup, non-hanging piped `stdin` forwarding (`GetFileType` + `PeekNamedPipe`), automatic UTF-8 stdout/stderr encoding on piped CLI streams without requiring `PYTHONUTF8`/`PYTHONIOENCODING`, context-aware `0xC0000135` / `0xC0000142` diagnostic hints (distinguishing missing `--ro-bind` from already-bound `USER32.dll`/`WinSta0` AppContainer incompatibilities such as `node.exe` as a guest), synchronized Python `3.10–3.15` / Windows `10–11` classifiers, and verified PyInstaller `--onedir` (`17.17 MiB`, `53` files, `~140 ms` warm from a Python-less `.NET 10` host) / Nuitka `--standalone` freeze compatibility into standalone `wwrap.exe`.
- **Built-in JSON-RPC 2.0 MCP stdio server (`--mcp`)**: exposes `run_sandboxed_python`, `run_sandboxed_process` (`oneOf` string-array or string `command` schema), and read-only `get_sandbox_policy` (active `python_available`, roots, defaults, and ceilings, excluding `env`), with `duration_ms` and `sandbox_error` telemetry fields alongside `isError`, explicit `--python <path>` support for frozen `wwrap.exe --mcp` (hiding `run_sandboxed_python` and failing closed with `rc=125` + `sandbox_error: true` when frozen without `--python`), default-deny policy unless `--ro-bind` / `--bind` are supplied, unified `_canonical` DOS 8.3 / raw-path (`\??\`, `ADS`, `C:foo`) / junction validation, unbypassable `--mem` / `--timeout` / `--max-procs` ceilings, and recommended `--isolate-session` per-call isolation (plus automatic one-shot shared `_PROFILE` recovery on external `--cleanup` `Win32 error 2` and a diagnostic hint on `venv` `rc=101` with `max_processes=1`).
- **Smart interpreter discovery, lean `py_mirror`, ephemeral pool & fast paths**: handles user `%LOCALAPPDATA%` (`pymanager`) installs, administrator-owned `C:\` installs via lean `%LOCALAPPDATA%\win_wrap\py_mirror` (`Lib\site-packages` excluded by default, opt-in via `WIN_WRAP_MIRROR_SITE_PACKAGES=1`, with preserved `Lib\__pycache__` timestamps), virtual environments (`venv` via pre-pinned refcounts, `_AclPathLock`-coordinated `os.replace`, and cross-process locked crash-recoverable `pyvenv.cfg` backups under `STATE_DIR\venv_cfg_backups`), background single-use `isolate_session` profile pool (`WIN_WRAP_DISABLE_SESSION_POOL=1` opt-out, unified `_RECORDS_IO_LOCK` discipline, synchronous host ACE revocation & `cleanup_sandbox`/`atexit` drain), `_ENV_DIRS_CACHE` / `_GRANTED` / `_EXE_RESOLVE_CACHE` / inline small-stdin pipe write fast paths, clean general `_base_env` (scientific-stack env defaults scoped to `run_python_core`), and CPython 3.14/3.15 realpath warning filtering.
- **Persistent state tracking & verification runners**: `STATE_DIR` under `%LOCALAPPDATA%\win_wrap` (`%TEMP%` fallback), `cleanup_sandbox` recovery, [run_win_sandbox_check.py](run_win_sandbox_check.py) (188 checks), [run_win_sandbox_field_test.py](run_win_sandbox_field_test.py) (17 scenarios), and smart zero-PATH [RUN_ME.bat](RUN_ME.bat) (invokes `run_win_sandbox_check.py --all-pythons` automatically; optional `--no-pause`).
- **Governance & full bilingual docs**: MIT `LICENSE`, CI workflows, issue/PR templates, and 14 paired English/Arabic docs with visual RTL/LTR layout (including Node.js, C#, Go, Rust, and C++ `CreateProcessW` examples).

### Known Boundaries & Verified Matrix Notes

| Verified Environment (Non-Admin User Account) | Verified Score | Key Notes |
| :--- | :--- | :--- |
| **Windows 11 (`x64`, `Python 3.13.15`, `%LOCALAPPDATA%`)** | **`188/188`** + **`17/17`** (`13.4s`) | `30/30` 4-thread `venv` & `12/12` Arabic nested `.venv` `isolate_session` stress with `0` leaked SIDs; `4` parallel workers `79.5ms`; `24.79 calls/s` (`--mcp`, `11.79 MB` private); `wwrap.exe --onedir` `17.17 MiB` / `~140 ms` warm from `.NET 10`; Node.js v24 verified as external `--mcp` host (`node.exe` guest hits `0xC0000142` via `USER32.dll`) |
| **Windows 10 (`x64`, 7 installs `3.10.11–3.15.2`, prior run)** | **`165/165`** (`26–32s`) + **`17/17`** (`21.0–23.6s`) | All custom `C:\` installs and `%LOCALAPPDATA%` `pymanager` (`3.15.2`) verified via `py_mirror` and warm fast paths |

- Windows virtual environments (`venv`) require `max_processes >= 2` because `venvlauncher.exe` spawns the base interpreter (`max_processes=1` returns `rc=101`).
- User-mode AppContainer isolation excludes host kernel CVEs and shared-hardware timing channels (see [SECURITY.md](SECURITY.md)).
