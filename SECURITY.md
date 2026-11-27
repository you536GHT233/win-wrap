[English](SECURITY.md) | [Arabic version](SECURITY.ar.md) · [Home](README.md) · [Beginner & API Manual](USAGE.md) · [Technical Architecture](WIN_SANDBOX.md)

# Security Policy

### Supported versions, non-admin `py_mirror` security guarantees, Windows kernel threat model, out-of-scope boundaries, and private vulnerability reporting.

---

## Supported Versions

Only the current release series receives security updates and fixes:

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

---

## Tested Platforms, Runtime Compatibility, and Disclaimer

- **Operating System:** Built for 64-bit Windows (`x64`). Empirically verified under non-admin standard user accounts across:
  - **Windows 11 (`x64`)**: `Python 3.13.15` (`%LOCALAPPDATA%` install) — **`PASS=196 FAIL=0 SKIP=0`** and **`PASS=17 FAIL=0 SKIP=0`** (`14.0s`).
  - **Windows 10 (`x64`)**: **7 Python installations across 5 versions** (`3.10.11`, `3.11.9`, two `3.12.10` installs, `3.14.10`, and two `3.15.2` installs across custom `C:\` and `%LOCALAPPDATA%` `pymanager` paths) — **`PASS=196 FAIL=0 SKIP=0`** (`33–35s`) and **`PASS=17 FAIL=0 SKIP=0`** (`17.5–19.3s`).
- **Non-Admin `py_mirror` & Ephemeral Pool Security Properties:** When running administrator-owned `C:\Python*` installations lacking `ALL APPLICATION PACKAGES` `READ_MASK` (`0x001200A9`) and user `WRITE_DAC` (or running `isolate_session=True` against user-owned Python roots lacking default read rights), `Win-wrap` stages a lean user-owned runtime mirror at `%LOCALAPPDATA%\win_wrap\py_mirror\<Name>_<16hex>` (`Lib\site-packages` excluded by default; opt-in via `WIN_WRAP_MIRROR_SITE_PACKAGES=1`). Only inheritable `S-1-15-2-1:(OI)(CI)(RX)` (`0x001200A9`) is granted — never write access — keeping host `C:\Python*` DACLs completely untouched. Temporary `pyvenv.cfg` mirror updates are guarded by a cross-process `_InterProcessLock` with crash-durable backups under `STATE_DIR\venv_cfg_backups`, restored on exit and recovered by `cleanup_sandbox()` if an owner PID crashes. For `isolate_session=True`, every pooled AppContainer SID is strictly single-use, persistent host ACEs are recorded before mutation and revoked synchronously on exit, and `cleanup_sandbox()` / `atexit` drain all pre-warmed and retired profiles cleanly (`WIN_WRAP_DISABLE_SESSION_POOL=1` disables pooling).
- **Python Runtime:** Supports **Python `3.10` through `3.15`** (`>= 3.10`, x64, stdlib only) across `%LOCALAPPDATA%`, custom `C:\`, and `venv` virtual environments (`max_processes >= 2`).

> [!IMPORTANT]
> **Operational Verification Requirement**: Before production reliance, run `python -B run_win_sandbox_check.py` and `python -B run_win_sandbox_field_test.py` (or [RUN_ME.bat](RUN_ME.bat)) on the target host (`~1.9–7.9 s` lean initial mirror build by default) to confirm `PASS=196 FAIL=0 SKIP=0` and `PASS=17 FAIL=0 SKIP=0`. Provided "AS IS" under the [MIT License](LICENSE).

---

## Threat Model

`Win-wrap` (`wwrap`) confines untrusted child processes (Python snippets or native `.exe` binaries) using standard Windows kernel primitives with zero external dependencies:

1. **Zero-capability Windows AppContainer (`CapabilityCount = 0`)**: low-privilege SID (`S-1-15-2-...`) causes the Windows kernel and Windows Filtering Platform (WFP) to block outbound/inbound/loopback sockets and reject writes outside explicitly granted paths.
2. **Windows Job Object quotas**: hard caps on memory (`--mem`), wall/CPU execution (`--timeout`), and active processes (`--max-procs`), monitored via `WaitForSingleObject` + concurrent stdio pipe pumps and terminated across the process tree via unconditional `TerminateJobObject` and `KILL_ON_JOB_CLOSE`.
3. **Job UI limits (`JOB_OBJECT_UILIMIT_ALL = 0xFF`)**: blocks clipboard, global atoms, desktop switching, display settings, and cross-window messages.
4. **Explicit handle filtering (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`)**: inheritance limited strictly to the 3 redirected stdio pipe handles.
5. **Least-privilege NTFS DACLs, global DACL locking & fail-closed path guards**: `READ_MASK = 0x001200A9` (`--ro-bind`), `WRITE_MASK = 0x001301FF` (`--bind` / `cwd`), explicit `DENY` ACE subtraction (`ACCESS_DENIED_ACE_TYPE = 1`), `INHERIT_ONLY_ACE` (`0x08`) filtering, raw pre-normalization rejection (`rc=125`) of `\??\`, `\\.\`, `\\?\UNC\`, `\\?\Volume`, drive-relative paths (`C:foo`), NTFS Alternate Data Streams (`ADS`, `:stream`), and NUL bytes, fail-closed protected-root validation (recovering `SystemRoot` via `GetWindowsDirectoryW` when absent and raising `SandboxError` if `USERPROFILE` or `SystemRoot` cannot be determined), pre-ACL PE `MZ` header validation and `pyvenv.cfg` `home` integrity validation, automatic rollback of newly granted shared-mode ACEs if launch fails (`CreateProcessW`), DOS 8.3/symlink/NTFS directory junction (`FILE_ATTRIBUTE_REPARSE_POINT = 0x0400`) validation, fail-closed rejection (`rc=125`) of nonexistent explicit `--cwd` paths (auto-cleaned temp scratch is created only when `cwd` is omitted; paths `> 260` chars work in `--bind`/`--ro-bind` when `LongPathsEnabled=1` and fail closed with `rc=125` / Win32 `error 267` in `--cwd`), ancestor ACL deduplication, and unified global NTFS DACL serialization (`_AclPathLock`: in-process lock + `WAIT_ABANDONED`-safe Win32 Named Mutex `Local\WinWrapAclGlobal`) preventing lost-update and parent-child `(OI)(CI)` inheritance races under concurrent `isolate_session=True` loads.
6. **MCP stdio policy ceilings, strict `command[0]` / `pyvenv.cfg` boundary, introspection & per-call isolation**: operator flags (`--ro-bind`, `--bind`, `--python`, `--mem`, `--timeout`, `--max-procs`) act as unbypassable ceilings for agent requests, with canonical DOS 8.3, raw-path (`\??\` / `ADS` / `C:foo`), and symlink/junction validation matching the core path guards. `run_sandboxed_process` strictly enforces PE (`MZ`) validation, rejects executables inside writable roots unless explicitly allowed read-only via `--ro-bind`, and restricts `command[0]` plus all `_exe_roots()` / `pyvenv.cfg` roots to trusted Windows system directories (`System32`, `SysWOW64`, direct `SystemRoot`), operator `--ro-bind` roots, or trusted Python roots before any ACL grant. Read-only `get_sandbox_policy` exposes active roots/ceilings and `python_available` without exposing operator `env` values, and execution responses include `duration_ms` and `sandbox_error` alongside `isError`. Frozen `wwrap.exe --mcp` blocks self-execution of `wwrap.exe` (`rc=125`, `sandbox_error: true`) and hides `run_sandboxed_python` unless an explicit non-reparse `--python <path>` is configured. In default shared mode, `--ro-bind` grants inheritable `(OI)(CI)(RX)` ACEs on the shared `win_sandbox.v1` SID that persist until `--cleanup` (and if `--cleanup` deletes `win_sandbox.v1` externally, the engine rebuilds the shared profile once automatically); launch with `--isolate-session` whenever sessions must be strictly isolated per call (backed by the pre-warmed ephemeral session pool and global DACL lock).

---

## Known Out-of-Scope Boundaries

- **Shared host filesystem namespace**: unlike Linux `bubblewrap`, directories natively readable by `ALL APPLICATION PACKAGES` (`S-1-15-2-1`, e.g., `C:\Windows`, `C:\Program Files`) remain readable (never writable).
- **World-readable host data**: never place secrets in locations readable by `ALL APPLICATION PACKAGES`.
- **Interactive GUI apps & desktop/UI-linked binaries**: binaries requiring desktop handles, `WinSta0`, `USER32.dll`/`SHELL32.dll` initialization (such as GUI apps or `node.exe` as a guest — which exits `0xC0000142` under zero-capability AppContainer, though **Node.js works cleanly as an external host** driving `wwrap` / `--mcp`), user profiles, or WMI (such as interactive `powershell.exe` / `platform.*` queries) are unsupported and may fail under AppContainer / `JOB_OBJECT_UILIMIT_ALL` (`0xFF`)—especially on Windows 10—even when minimal non-interactive calls like `powershell.exe -NoProfile` or `platform.system()` succeed on newer Windows 11 / Python 3.13+ builds.
- **Host OS & hardware boundaries**: host kernel CVEs, microarchitectural side channels, and malicious kernel drivers depend on Windows updates.
- **Unbounded MCP launches**: configure `--ro-bind`, `--bind`, and ceilings whenever serving AI hosts.

---

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for vulnerabilities or sandbox escapes. Report findings privately via **GitHub Security Advisories** ("Report a vulnerability") and include:

1. Affected `Win-wrap` version (`wwrap --version`) and Windows build (`winver`).
2. Python version and execution mode (CLI, Python API, `--mcp`, or standalone `wwrap.exe`).
3. Exact CLI flags or API arguments used.
4. Minimal proof-of-concept reproducing the issue.
