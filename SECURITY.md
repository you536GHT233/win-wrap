[English](SECURITY.md) | [Arabic version](SECURITY.ar.md) · [Home](README.md) · [Beginner & API Manual](USAGE.md) · [Technical Architecture](WIN_SANDBOX.md)

# Security Policy

### Supported versions, structured Windows kernel threat model, clear protection boundaries, operator responsibilities, and private vulnerability reporting.

---

## Supported Versions

Only the current release series receives security updates and fixes:

| Version | Supported |
| :--- | :--- |
| `0.1.x` (`0.1.2` latest) | Yes |
| `< 0.1.0` | No |

---

## Tested Platforms, Runtime Compatibility, and Disclaimer

- **Operating System**: Built for 64-bit Windows (`x64`, Windows 10 and Windows 11) under standard non-admin user accounts (see **[WIN_SANDBOX.md §8](WIN_SANDBOX.md#8-post-optimization-empirical-results-windows-11-and-windows-10)** for the full 8-environment verification matrix).
- **Python Runtime**: Supports **Python `3.10` through `3.15`** (`>= 3.10`, x64, stdlib + `ctypes` only, 39 bound Win32 functions) across `%LOCALAPPDATA%`, custom `C:\`, and `venv` virtual environments (`max_processes >= 2`).
- **Non-Admin `py_mirror` & Ephemeral Pool Guarantees**:
  - When host `C:\Python*` lacks `ALL APPLICATION PACKAGES` read rights (`0x001200A9`) and non-admin `WRITE_DAC`, `Win-wrap` stages a lean user-owned read-only mirror at `%LOCALAPPDATA%\win_wrap\py_mirror\<Name>_<16hex>` (`Lib\site-packages` excluded by default; opt-in via `WIN_WRAP_MIRROR_SITE_PACKAGES=1`). Only `S-1-15-2-1:(OI)(CI)(RX)` is granted — never write access — keeping host `C:\Python*` DACLs untouched.
  - Temporary `pyvenv.cfg` mirror updates are guarded by a cross-process `_InterProcessLock` with crash-durable backups under `STATE_DIR\venv_cfg_backups`, restored on exit and recovered by `cleanup_sandbox()` if an owner PID dies.
  - In `isolate_session=True`, every pooled AppContainer SID is strictly single-use; persistent host ACEs are recorded before mutation and revoked synchronously on exit, and `cleanup_sandbox()` / `atexit` drain all pooled profiles cleanly (`WIN_WRAP_DISABLE_SESSION_POOL=1` disables pooling).

> [!IMPORTANT]
> **Operational Verification Requirement**: Before production reliance, run `python -B run_win_sandbox_check.py` (which runs the `202` checks in [tests/test_win_sandbox.py](tests/test_win_sandbox.py)) and `python -B run_win_sandbox_field_test.py` (`17` scenarios), or [RUN_ME.bat](RUN_ME.bat), on the target host to confirm `PASS=202 FAIL=0 SKIP=0` and `PASS=17 FAIL=0 SKIP=0`. Provided "AS IS" under the [MIT License](LICENSE).

---

## Threat Model

`Win-wrap` (`wwrap`) confines untrusted child processes (Python snippets or native `.exe` binaries) using standard Windows kernel primitives with zero external dependencies.

### What Is Protected

1. **Network Access (Zero-Capability AppContainer)**:
   - Launches children with `CapabilityCount = 0` (`S-1-15-2-...`), causing the Windows kernel and Windows Filtering Platform (WFP) to drop outbound, inbound, and loopback TCP/UDP/RAW sockets automatically.
2. **CPU, Memory, and Process Trees (Job Objects)**:
   - Binds suspended processes to a Job Object before `ResumeThread`, enforcing hard caps on RAM (`--mem`), concurrent processes (`--max-procs`), and wall/CPU time (`--timeout`) with unconditional `TerminateJobObject` and `KILL_ON_JOB_CLOSE`.
3. **Desktop, UI, and Handle Isolation**:
   - Enforces `JOB_OBJECT_UILIMIT_ALL = 0xFF` (blocking clipboard, global atoms, desktop switching, display settings, and cross-window messages) and restricts handle inheritance (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`) strictly to the 3 redirected stdio pipes.
4. **Filesystem, Registry, and Path Validation (Fail-Closed)**:
   - Grants only least-privilege NTFS DACLs: `READ_MASK = 0x001200A9` (`--ro-bind`) and `WRITE_MASK = 0x001301FF` (`--bind` / `cwd`), filtering `INHERIT_ONLY_ACE` (`0x08`) and subtracting explicit `DENY` ACEs (`ACCESS_DENIED_ACE_TYPE = 1`).
   - Blocks raw pre-normalization bypasses (`rc=125`): `\??\`, `\\.\`, `\\?\UNC\`, `\\?\Volume`, drive-relative paths (`C:foo`), NTFS Alternate Data Streams (`ADS`, `:stream`), NUL bytes, UNC paths, DOS 8.3 bypasses, symlinks, NTFS directory junctions (`FILE_ATTRIBUTE_REPARSE_POINT = 0x0400`), and nonexistent explicit `--cwd` paths.
   - Enforces fail-closed protected-root checks (recovering `SystemRoot` via `GetWindowsDirectoryW` when absent; raising `SandboxError` if `USERPROFILE` or `SystemRoot` cannot be resolved).
   - Serializes NTFS DACL edits globally via `_AclPathLock` (in-process lock + `WAIT_ABANDONED`-safe Win32 Named Mutex `Local\WinWrapAclGlobal`), rolls back newly granted shared-mode ACEs if launch fails, and isolates registry writes to the AppContainer virtual hive.
5. **Built-in MCP Server (`--mcp`) Policy Enforcement**:
   - Enforces operator flags (`--ro-bind`, `--bind`, `--python`, `--mem`, `--timeout`, `--max-procs`) as unbypassable ceilings; default-denies all agent directory arguments unless explicitly allowed by the operator.
   - Validates `command[0]` before any ACL grant: requires a valid Windows PE (`b"MZ"`) header, restricts `command[0]` and all `_exe_roots()` / `pyvenv.cfg` homes to trusted Windows system dirs (`System32`, `SysWOW64`, direct `SystemRoot`), operator `--ro-bind` roots, or trusted Python roots, and applies **longest-prefix wins with fail-closed tie-breaking** (`max_writable_depth >= max_ro_depth` -> rejected) so executables inside nested writable folders (e.g., `.sandbox_scratch` inside a `--ro-bind` workspace) are blocked.
   - Blocks self-execution in frozen `wwrap.exe --mcp` (`rc=125`, `sandbox_error: true`), hides `run_sandboxed_python` unless an explicit non-reparse `--python <path>` is passed, never exposes operator `env` via `get_sandbox_policy`, and rejects JSON-RPC batch arrays (`-32600`) when MCP protocol `2025-06-18` (or newer) is negotiated.

### What Is Not Protected (Out-of-Scope Boundaries)

- **Shared host filesystem namespace**: unlike Linux `bubblewrap`, directories natively readable by `ALL APPLICATION PACKAGES` (`S-1-15-2-1`, e.g., `C:\Windows`, `C:\Program Files`) remain readable (never writable).
- **World-readable host data**: secrets stored in folders readable by `ALL APPLICATION PACKAGES` are not hidden by a standard AppContainer (`--lpac` is planned for `v0.2.0`).
- **Interactive GUI apps & UI/WMI-linked binaries**: binaries requiring desktop handles, `WinSta0`, `USER32.dll`/`SHELL32.dll` initialization (such as GUI apps or `node.exe` as a guest — which exits `0xC0000142`, though **Node.js works reliably as an external host** calling `wwrap` / `--mcp`), user profiles, or WMI (such as interactive `powershell.exe`) are unsupported under `0xFF` (especially on Windows 10).
- **Host OS & hardware boundaries**: host kernel CVEs, microarchitectural side channels, and malicious kernel drivers are outside user-mode containment and depend on Windows updates.

### Operator Responsibilities

- **Use `--isolate-session` for `--mcp` servers**: In `v0.1.x` shared mode (`--mcp` without `--isolate-session`), `Win-wrap` emits a one-time startup warning on `stderr` because `(OI)(CI)(RX)` ACEs granted to the shared `win_sandbox.v1` SID persist until `--cleanup` and stay visible to later tool calls. Pass `--isolate-session` for strict per-call SID/ACL revocation (`--isolate-session` becomes the default for `--mcp` in `v0.2.0`).
- **Keep directory grants minimal**: Never bind `%USERPROFILE%`, drive roots, or system folders; always configure explicit `--ro-bind`, `--bind`, and resource ceilings (`--mem`, `--timeout`, `--max-procs`) when serving AI agents.
- **Verify release binaries**: When deploying prebuilt `wwrap.exe` releases, verify `SHA256SUMS.txt` and GitHub artifact build provenance (`gh attestation verify`).

---

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for vulnerabilities or sandbox escapes. Report findings privately via **GitHub Security Advisories** ("Report a vulnerability") and include:

1. Affected `Win-wrap` version (`wwrap --version`) and Windows build (`winver`).
2. Python version and execution mode (CLI, Python API, `--mcp`, or standalone `wwrap.exe`).
3. Exact CLI flags or API arguments used.
4. Minimal proof-of-concept reproducing the issue.
