[English](WIN_SANDBOX.md) | [Arabic version](WIN_SANDBOX.ar.md) · [Home](README.md) · [Beginner & API Manual](USAGE.md) · [MCP & Multi-Language Hooks](INTEGRATION_HOOKS_WIN.md) · [Security Policy](SECURITY.md)

# Deep Technical Architecture & Reference `Win-wrap` (`wwrap`) — `v0.1.2`

### Detailed engineering specification of the four Windows kernel defense layers, non-admin `py_mirror` staging, Win32 API execution sequence, and full empirical Windows 10 & 11 benchmark tables.

**`Win-wrap`** (`wwrap` / `win-wrap` / `win-sandbox`; Python package `win_wrap` / `win_sandbox`, MIT licensed) is a zero-dependency OS-level Windows isolation engine built strictly on Python's standard library (`>= 3.10`) and direct Win32 `ctypes` calls (`kernel32.dll`, `advapi32.dll`, `userenv.dll`). See [USAGE.md](USAGE.md) for beginner walkthroughs and standalone `wwrap.exe` bundling.

---

## Contents

1. [Practical Native Windows Alternative Inspired by bubblewrap](#1-practical-native-windows-alternative-inspired-by-bubblewrap)
2. [Core Four-Layer Kernel Defense Architecture](#2-core-four-layer-kernel-defense-architecture)
3. [Step-by-Step Kernel Execution Sequence](#3-step-by-step-kernel-execution-sequence)
4. [Resource Quotas, Host ACLs and py_mirror Telemetry](#4-resource-quotas-host-acls-and-py_mirror-telemetry)
5. [Known Operational Boundaries and Compatibility Disclaimer](#5-known-operational-boundaries-and-compatibility-disclaimer)
6. [Python API, CLI and Built-in MCP Server Reference](#6-python-api-cli-and-built-in-mcp-server-reference)
7. [Self-Test and Diagnostic Suite](#7-self-test-and-diagnostic-suite)
8. [Post-Optimization Empirical Results: Windows 11 and Windows 10](#8-post-optimization-empirical-results-windows-11-and-windows-10)

---

## 1. Practical Native Windows Alternative Inspired by bubblewrap

General public reference estimates for Linux `bubblewrap` (`bwrap`) cite roughly `~100–200 KB` binary size, `< 20–50 ms` warm startup, and minimal supervisor RSS (reference context rather than local benchmarks). Because Windows lacks POSIX namespaces (`user`, `mount`, `pid`, `/proc`), **`Win-wrap`** enforces practical equivalent confinement using Windows kernel primitives:

| Capability | Linux `bubblewrap` (`bwrap`, reference) | `Win-wrap` (`wwrap`, measured) | Heavy VMs / Docker Desktop |
| :--- | :--- | :--- | :--- |
| **Root / Admin Required** | No (unprivileged `userns` or `setuid`) | **No (standard non-admin user)** | Usually (service / Hyper-V / WSL2) |
| **Daemon Required** | None (direct syscalls) | **None (direct Win32 `ctypes` calls)** | Persistent daemon + guest VM |
| **Isolation Mechanism** | Mount/User/PID/Net Namespaces + `seccomp-bpf` + `NO_NEW_PRIVS` | **Zero-capability AppContainer + NTFS DACLs + Job Objects (`UI_RESTRICT_ALL`) + UIPI + Virtual Registry** | Full hypervisor / Linux guest VM |
| **Dependencies & Size** | `~100–200 KB` C binary (`libc`, `CONFIG_USER_NS`) | **Python stdlib only (zero runtime packages; 39 Win32 API calls)** | Daemon + gigabyte disk images |
| **Warm Startup Latency** | `< 20–50 ms` (general estimate) | **`+11.1 ms` to `+13.2 ms` shared on Win11 (`24–51 ms` total; `34–43 ms` `isolate_session` native); `+23–27 ms` on Win10** | Seconds to tens of seconds |
| **Runtime Memory Overhead** | Minimal supervisor RSS | **Zero daemon RSS (`11.14–11.25 MB` private RAM / `17.46–19.68 MB` WS, peak `21.80 MB` for Win11 MCP)** | Hundreds of MB to GB |
| **Filesystem Exposure** | Empty `tmpfs` + `--ro-bind` / `--bind` | **Host namespace with denied `%USERPROFILE%`/roots + `--ro-bind` (`0x001200A9`) / `--bind` (`0x001301FF`) + `py_mirror` + 8.3/symlink guards** | Virtualized image / volume mounts |
| **Network Isolation** | `--unshare-net` (empty netns) | **Zero capabilities (`CapabilityCount = 0`), so Windows kernel/WFP drops sockets automatically** | Virtual NAT / firewall rules |
| **Process Tree & Memory** | External `cgroups` / `ulimit` | **Built-in Kernel Job Objects + `WaitForSingleObject` + `TerminateJobObject`** | VM RAM + cgroups inside guest |

---

## 2. Core Four-Layer Kernel Defense Architecture

### Layer 1: Zero-Capability AppContainer Token & Automatic Kernel/WFP Socket Blocking

- Creates/derives a Low-Privilege AppContainer `SID` via `userenv.dll` (`CreateAppContainerProfile` / `DeriveAppContainerSidFromAppContainerName`).
- Launches the child via `CreateProcessW` (`EXTENDED_STARTUPINFO_PRESENT`) with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` holding **`CapabilityCount = 0`**.
- Because zero capability SIDs are granted, the Windows kernel automatically enforces:
  - **Automatic Socket Drop via Windows Filtering Platform (WFP)**: kernel/WFP blocks outbound, inbound, and loopback TCP/UDP/RAW sockets (`WSAEINVAL` / `WSAEACCES` / `PermissionError`) without programming manual WFP rules.
  - **UIPI (User Interface Privilege Isolation)**: blocks window message hooks and desktop snooping.
  - **Virtual Registry Isolation**: redirects registry writes to the container's virtual hive rather than host `HKCU` / `HKLM`.
  - **User Data Protection**: denies `%USERPROFILE%`, Documents, Desktop, browser profiles, and credentials by default.

### Layer 2: Explicit NTFS DACLs, Non-Admin `py_mirror`, and Suspended Launch

- Inspects and applies least-privilege DACLs via `advapi32.dll` (`ConvertStringSidToSidW`, `GetNamedSecurityInfoW`, `SetEntriesInAclW`, `SetNamedSecurityInfoW`), with ancestor ACL deduplication and unified global serialization via `_AclPathLock` (in-process `threading.Lock` + `WAIT_ABANDONED`-safe Win32 Named Mutex `Local\WinWrapAclGlobal`) so concurrent `isolate_session=True` grants/revokes, parent-child `(OI)(CI)` inheritance propagation, and `pyvenv.cfg` replacements never suffer lost-update races or orphaned SIDs (while sandboxed child processes execute fully in parallel):
  - `read_dirs` / `--ro-bind`: `READ_MASK = 0x001200A9` (`FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`, `(OI)(CI)(RX)`).
  - `write_dirs` / `--bind`: `WRITE_MASK = 0x001301FF` (`READ_MASK | FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD`, `(OI)(CI)(RXW)`).
- Ignores `INHERIT_ONLY_ACE` (`0x08`) and subtracts `ACCESS_DENIED_ACE_TYPE` (`1`), raising fail-closed `SandboxError` before launch when an explicit `DENY` ACE blocks access.
- **Automatic Non-Admin `py_mirror` & Virtual Environment (`venv`) Support**:
  - Administrator-owned `C:\Python3xx` folders grant `0x00000000` to AppContainer SIDs and deny `WRITE_DAC` (`SetNamedSecurityInfoW` error `5`) to standard users. On `SetNamedSecurityInfoW` failure (or `isolate_session=True` against roots without default `ALL APPLICATION PACKAGES` `RX`), `Win-wrap` stages a lean user-owned read-only mirror at `%LOCALAPPDATA%\win_wrap\py_mirror\<Name>_<16hex>` with `S-1-15-2-1:(OI)(CI)(RX)`.
  - Staging copies top-level binaries/DLLs, `DLLs/`, and `Lib/` (preserving `Lib\__pycache__` and `atime`/`mtime` via `os.utime` so `-B` reuses `.pyc` files) while excluding `site-packages`, `test`, `idlelib`, `turtledemo`, `ensurepip`, and `*.pdb` by default (opt-in via `WIN_WRAP_MIRROR_SITE_PACKAGES=1`, keyed distinctly via `|sp=0` vs `|sp=1` in the FNV-1a cache hash), writing `.winsbx_mirror_ok` under `_InterProcessLock`.
  - `_exe_roots` reads `pyvenv.cfg` (`home` / `executable`) so both `venv` and base interpreter roots are permitted. When mirrored, `_acquire_venv_cfg_mirror` / `_release_venv_cfg_mirrors` guard `pyvenv.cfg` mutations with a per-path cross-process `_InterProcessLock` and write a crash-durable backup (`STATE_DIR\venv_cfg_backups\<hash>.orig` + `.meta` with active holder PIDs) before rewriting `pyvenv.cfg`, restoring original bytes on exit (`finally` and `_atexit_cleanup`) and recovering orphaned dead-PID backups in `cleanup_sandbox()`. `venv` launchers spawn the base interpreter, requiring `max_processes >= 2` (`1` returns `rc=101`).
  - Strips benign CPython 3.14/3.15 `Failed to find real location of ...python*.exe` stderr lines.
- **Ephemeral Session Pool (`isolate_session=True`)**: In persistent Python / `--mcp` hosts, background workers pre-warm up to `3` single-use AppContainer profiles (`_EPHEMERAL_POOL_SIZE = 3`) and delete retired profiles asynchronously after synchronous foreground host ACE revocation (`_RECORDS_IO_LOCK` consistently guards `SESSIONS_RECORDS_FILE` across runtime and `cleanup_sandbox()`, isolated from `_GRANT_LOCK`). Automatically disabled for one-shot CLI invocations (or via `WIN_WRAP_DISABLE_SESSION_POOL=1`) and synchronously drained in `cleanup_sandbox()` / `atexit`.
- Tracks persistent ACEs/sessions in `%LOCALAPPDATA%\win_wrap` (`.winsbx_granted_records` / `.winsbx_sessions_records`, with `%TEMP%` fallback).

### Layer 3: Kernel Job Objects, `WaitForSingleObject`, and `TerminateJobObject`

- Binds the suspended process to an anonymous Job Object (`CreateJobObjectW` + `AssignProcessToJobObject`) before `ResumeThread`, enforcing:
  - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`.
  - `JOB_OBJECT_LIMIT_JOB_MEMORY` and `JOB_OBJECT_LIMIT_PROCESS_MEMORY`.
  - `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`, `JOB_OBJECT_LIMIT_JOB_TIME`, and `BELOW_NORMAL_PRIORITY_CLASS`.
  - `JOB_OBJECT_UILIMIT_ALL = 0xFF` (all 8 UI restrictions).
- Monitors exit deterministically via **`WaitForSingleObject(proc, timeout_ms)`** alongside Win32 pipe threads (`ReadFile` / `WriteFile` + `CancelIoEx` on both timeout and exception `finally` cleanup; empty or `<= 32 KiB` stdin payloads write synchronously inline into a `64 KiB` pipe buffer without spawning a writer thread), queries CPU accounting (`QueryInformationJobObject`), and unconditionally invokes **`TerminateJobObject(job, EXIT_TIMEOUT)`** (`124`) to wipe out the entire process tree.

### Layer 4: Strict Handle Whitelist, Fast-Path Caching & Env Sanitization

- Passes `bInheritHandles=True` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` holding **strictly the 3 stdio pipe handles**.
- Bounds capture (`MAX_CAPTURE_BYTES = 2 MiB` per stream) while draining excess output cleanly.
- Eliminates startup & warm-path overhead via lazy stdlib imports (`json`/`shutil`/`tempfile`, zero top-level `re`/`subprocess`), cached `_GRANTED` / `_ENV_DIRS_CACHE` / `_EXE_RESOLVE_CACHE` (pure-Python `_which_fast`) / `ALL_APP_PACKAGES_SID`, deduplicated `realpath` resolution, lock-free non-persistent scratch grants, and `os.rmdir` fast-path cleanup while passing a secret-stripped minimal environment (scientific-stack defaults such as `MPLBACKEND=Agg`, `OPENBLAS_NUM_THREADS=1`, and `OMP_NUM_THREADS=1` are scoped strictly to `run_python_core`).

---

## 3. Step-by-Step Kernel Execution Sequence

1. **Validate inputs**: Clamp quotas, strip `\\?\` / `\\.\`, expand DOS 8.3 short paths (`PROGRA~1`, etc.), and reject drive/system/user-profile roots, UNC paths, symlinks, and Windows NTFS directory junctions (`_is_link_or_junction` checks both `os.path.islink` and `os.lstat().st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT (0x0400)`).
2. **Acquire lock & prepare SID**: Acquire `%TEMP%\.winsbx_active.lock`, recover crashed dead-PID sessions in `STATE_DIR\.winsbx_sessions_records`, and prepare shared `win_sandbox.v1` or ephemeral `.s_<pid>_<hex>`.
3. **Resolve runtime & ACLs**: Check `pyvenv.cfg` / interpreter roots, stage or reuse `py_mirror` if non-admin `SetNamedSecurityInfoW` fails or `isolate_session=True` requires it, and grant `0x001200A9` (`RX`) / `0x001301FF` (`RXW`).
4. **Build Job Object & Pipes**: Configure memory, process, CPU, UI (`0xFF`), and kill-on-close limits plus anonymous stdio pipes.
5. **Create Process Suspended**: Call `CreateProcessW` (`CREATE_SUSPENDED`, zero-capability `SECURITY_CAPABILITIES`, 3-handle `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), then close child pipe ends in parent for proper EOF.
6. **Assign Job & Resume**: Call `AssignProcessToJobObject`, then `ResumeThread` (calling `TerminateProcess` if either fails).
7. **Pump Pipes, Wait & Terminate Tree**: Run 2 stdout/stderr reader threads alongside `WaitForSingleObject` (writing empty or `<= 32 KiB` stdin synchronously inline into a `64 KiB` pipe buffer and spawning a 3rd writer thread only when `stdin > 32 KiB`), query exit code & CPU accounting, call unconditional `TerminateJobObject(job, EXIT_TIMEOUT)`, cancel any stalled pipe I/O via `CancelIoEx`, join threads, and filter benign 3.14/3.15 warnings.
8. **Cleanup**: Restore `pyvenv.cfg` and clear its backup in `finally` (also covered by `_atexit_cleanup` / `cleanup_sandbox` recovery), revoke ephemeral ACEs/profile (`isolate_session=True`), delete owned temp scratch dir, release locks, and close handles.

---

## 4. Resource Quotas, Host ACLs and py_mirror Telemetry

### Enforced Bounds (`describe_limits()`)

| Parameter | Default | Minimum | Hard Ceiling |
| :--- | :--- | :--- | :--- |
| **Timeout (`timeout`)** | `30` sec | `1` sec | `120` sec (`HARD_MAX_TIMEOUT`) |
| **Memory Limit (`memory_limit_mb`)** | `512` MiB | `64` MiB | `4096` MiB (`HARD_MAX_MEMORY_MB`) |
| **Active Processes (`max_processes`)** | `2` | `1` | `64` (`HARD_MAX_PROCESSES`) |
| **Captured Output (`MAX_CAPTURE_BYTES`)** | `2 MiB` | - | `2 MiB` per stream |
| **Exit Grace (`CPU_GRACE_SECONDS`)** | `2` sec | - | Fixed kernel grace window |

### Empirically Observed Host Permissions & Mirror Behavior (Non-Admin Users)

Across all tested **Windows 10 x64** (`3.10.11`–`3.15.2`) and **Windows 11 x64** (`3.13.15`) non-admin accounts, `aap_default_rx_on_python` is `False` (initial AppContainer access mask on `<PYTHON_HOME>` is `0x00000000`):

| Interpreter Install Path | Host NTFS DACL (`icacls`) Observed | Shared Mode Strategy | `isolate_session=True` Strategy |
| :--- | :--- | :--- | :--- |
| **Custom `C:\Python*` / System Root** *(Win10 `3.10`–`3.15`)* | `Administrators:(F)`, `SYSTEM:(F)`, `Users:(RX)`, `Authenticated Users:(M)` | Non-admin lacks `WRITE_DAC` -> falls back to `py_mirror` (`S-1-15-2-1:(OI)(CI)(RX)`) | Reuses `py_mirror` directly; per-run ACE touches only temp scratch (`0x001301FF`) |
| **User `%LOCALAPPDATA%` Install** *(Win10 `pymanager`, Win11 `3.13.15`)* | `<PC>\<USER>:(F)`, `SYSTEM:(F)`, `Administrators:(F)` | Grants `S-1-15-2-<SID>:(OI)(CI)(RX)` directly (cached in `_GRANTED`) | Stages/reuses `py_mirror` proactively so ephemeral runs avoid tree walks |
| **Sandbox Scratch Directory** | `%TEMP%\winsbx_diag_*` / scratch `cwd` | Grants `WRITE_MASK = 0x001301FF` (`RXW`) | Grants `0x001301FF` only on scratch/explicit `--bind`, revoked & deleted on exit |

> [!NOTE]
> **One-Time Cold Mirror Cost vs. Steady-State Latency**: Staging `%LOCALAPPDATA%\win_wrap\py_mirror\<Name>_<16hex>` runs once per Python install. Excluding `Lib\site-packages` by default cuts this Windows 11 developer host from `11,488` files / `395 MB` (`~84 s` cold) down to **`825` files / `38.67 MB` (`~7.9 s` cold)** (`~1.9 s` on clean Windows 10 installs), after which cached runs reuse the mirror immediately. Set `WIN_WRAP_MIRROR_SITE_PACKAGES=1` if global third-party packages must be mirrored (cached separately via `|sp=1`).

---

## 5. Known Operational Boundaries and Compatibility Disclaimer

### Compatibility & Disclaimer

- **Tested Platforms**: Empirically verified under non-admin accounts on **Windows 11 (`x64`, `Python 3.13.15`)** and **Windows 10 (`x64`, 7 Python installs across 5 versions `3.10.11–3.15.2`)**, covering `%LOCALAPPDATA%`, custom `C:\`, `venv` (`max_processes >= 2`), Node.js v24 as an external `--mcp` host, and standalone PyInstaller `--onedir` `wwrap.exe` (see **[§8](#8-post-optimization-empirical-results-windows-11-and-windows-10)** for the complete benchmark tables).
- **Disclaimer**: Provided "AS IS" under the [MIT License](LICENSE); run `python -B run_win_sandbox_check.py` (which executes the `202` checks in [tests/test_win_sandbox.py](tests/test_win_sandbox.py)) and `python -B run_win_sandbox_field_test.py` (`17` scenarios), or [RUN_ME.bat](RUN_ME.bat), on target machines before production deployment.

### What Is Protected

- **Pre-Launch Fail-Closed Path & Binary Guards**: Rejects `\??\`, `\\.\`, `\\?\UNC\`, `\\?\Volume`, drive-relative `C:foo`, NTFS ADS (`:stream`), NUL bytes, symlinks/NTFS junctions (`0x0400`), and nonexistent explicit `--cwd` pre-launch with `EXIT_SANDBOX` (`125`). Long paths (`> 260` chars) work in `--bind`/`--ro-bind` when `LongPathsEnabled=1` and fail closed with `rc=125` (`Win32 error 267`) in `--cwd` due to Windows' `CreateProcessW` `lpCurrentDirectory` limit.
- **Minimal Executable & MCP Grants**: Non-Python `.exe` targets grant `READ_MASK` (`0x001200A9`) strictly on `[exe]` unless `--ro-bind` / `read_dirs` covers sibling DLLs. In `--mcp` mode, `command[0]` and `_exe_roots()` / `pyvenv.cfg` homes require valid PE (`MZ`) headers and follow **longest-prefix wins with fail-closed tie-breaking** (`max_writable_depth >= max_ro_depth` -> rejected), while `2025-06-18`+ sessions reject JSON-RPC batch arrays (`-32600`).
- **Concurrency & Recovery**: Global `_AclPathLock` (`Local\WinWrapAclGlobal`) serializes NTFS DACL updates, failed launches roll back newly granted shared-mode ACEs, and if `--cleanup` deletes `win_sandbox.v1` externally, the engine rebuilds the shared profile once automatically on `Win32 error 2`.

### What Is Not Protected (Out-of-Scope Boundaries)

- **Shared Host Namespace & Kernel**: Shares the host kernel and system directories natively readable by `ALL APPLICATION PACKAGES` (`S-1-15-2-1`, e.g. `C:\Windows\System32`, `C:\Program Files`); not a Linux mount namespace or hypervisor VM.
- **Nested AppContainer**: Cannot nest inside an already-confined AppContainer (`Win32 error 87`).
- **GUI / `USER32.dll` / Profile / WMI Binaries**: Tools linking desktop/UI DLLs (`WinSta0`, e.g., GUI apps or `node.exe` as a guest — **Node.js works reliably as an external host** driving `wwrap`/`--mcp`), interactive `powershell.exe`, `pwsh.exe`, `certutil.exe`, `robocopy.exe`, `where.exe`, and WMI `platform.*` queries are unsupported and may fail init (`0xC0000142` / `0x8007045A` / `0xC06D007E`) under AppContainer / `JOB_OBJECT_UILIMIT_ALL` (`0xFF`)—especially on Windows 10—even when minimal non-interactive calls like `powershell.exe -NoProfile` or `platform.system()` succeed on newer Windows 11 / Python 3.13+ builds. Standard console binaries and `os.name` / `sys.platform` work reliably across versions.

### Operator Responsibilities

- **Missing Sibling DLLs vs. UI Init Failure**: `0xC0000135` / `0xC0000142` on an unbound folder suggests adding `--ro-bind <exe_dir>` for sibling DLLs, whereas `0xC0000142` on an already-bound directory indicates `USER32.dll`/`SHELL32.dll`/`WinSta0` AppContainer incompatibility.
- **Shared vs. Isolated `--mcp` Sessions**: In `v0.1.x` shared mode (`win_sandbox.v1`), `--ro-bind` grants inheritable `(OI)(CI)(RX)` ACEs that persist until `--cleanup`, and `--mcp` prints a one-time startup warning to `stderr` when `--isolate-session` is omitted. Launch `--mcp` with `--isolate-session` for strict per-call ACL revocation (`--isolate-session` becomes the default for `--mcp` in `v0.2.0`), and pass `--python <path>` when running frozen `wwrap.exe --mcp` to enable `run_sandboxed_python`.

---

## 6. Python API, CLI and Built-in MCP Server Reference

### Python Module Exports (`win_wrap` / `win_sandbox`)

```python
run_process_windows(
    cmd_args, cwd=None, timeout=30, memory_limit_mb=512, max_processes=2,
    read_dirs=(), write_dirs=(), env=None, stdin_data=None,
    *, profile_name=None, isolate_session=False
) -> tuple[str, str, int]

run_python_windows(
    code, timeout=30, cwd=None, memory_limit_mb=512, *,
    python_exe=None, max_processes=2, read_dirs=(), write_dirs=(),
    env=None, path_map=None, profile_name=None, isolate_session=False
) -> tuple[str, str, int]

run_python_core(core, code, timeout=40, memory_limit_mb=1024) -> str
probe(timeout=60, python_exe=None) -> tuple[bool, str]
cleanup_sandbox(extra_dirs=(), *, profile_name="win_sandbox.v1") -> list[str]
describe_limits(memory_limit_mb=512, timeout=30, max_processes=2) -> dict
is_supported() -> bool
cli_main(argv=None) -> int
```

Exceptions, Identifiers & Limit Constants: `SandboxError`, `EXIT_TIMEOUT = 124`, `EXIT_SANDBOX = 125`, `EXIT_UNSUPPORTED = 126`, `PROFILE_NAME = "win_sandbox.v1"`, `STATE_DIR`, `GRANTED_RECORDS_FILE`, `SESSIONS_RECORDS_FILE`, `DEFAULT_TIMEOUT = 30`, `HARD_MAX_TIMEOUT = 120`, `DEFAULT_MEMORY_MB = 512`, `MIN_MEMORY_MB = 64`, `HARD_MAX_MEMORY_MB = 4096`, `DEFAULT_MAX_PROCESSES = 2`, `MIN_MAX_PROCESSES = 1`, `HARD_MAX_PROCESSES = 64`, `CPU_GRACE_SECONDS = 2`, `MAX_CAPTURE_BYTES = 2097152`.

### Standalone CLI & Built-in `--mcp` Mode

```powershell
wwrap [OPTIONS] -- <COMMAND> [ARGS...]
win-wrap [OPTIONS] -- <COMMAND> [ARGS...]
win-sandbox [OPTIONS] -- <COMMAND> [ARGS...]
python -m win_wrap [OPTIONS] -- <COMMAND> [ARGS...]
wwrap --mcp [--ro-bind <dir>] [--bind <dir>] [--cwd <dir>] [--python <path>] [--mem <MB>] [--timeout <sec>] [--max-procs <N>]
```

| Option | Purpose |
| :--- | :--- |
| `--ro-bind <dir>` | Grant read-only (`RX`, `0x001200A9`) access (repeatable; defines `--mcp` allowed read roots) |
| `--bind <dir>` | Grant read-write (`RXW`, `0x001301FF`) access (repeatable; defines `--mcp` allowed write roots) |
| `--cwd <dir>` | Existing working directory inside sandbox (fail-closed `rc=125` if missing) |
| `--mem <MB>` | Memory limit `64–4096 MiB` (default `512`; acts as MCP ceiling) |
| `--timeout <sec>` | Timeout `1–120 s` (default `30`; acts as MCP ceiling) |
| `--max-procs <N>` | Active process cap `1–64` (default `2`; acts as MCP ceiling) |
| `--env KEY=VALUE` | Pass explicit environment variable (repeatable) |
| `--python <path>` | Explicit external `python.exe` for `run_sandboxed_python` in `--mcp` mode (required for frozen `wwrap.exe --mcp`) |
| `--isolate-session` | Ephemeral one-shot AppContainer SID deleted after exit |
| `--mcp` | Zero-dependency JSON-RPC 2.0 MCP server (`run_sandboxed_python`, `run_sandboxed_process`, `get_sandbox_policy` with `python_available`, `duration_ms`, and `sandbox_error`) |
| `--cleanup` | Clean leftover sandbox temp directories and profiles |
| `-V`, `--version` | Print `win-wrap 0.1.2` and exit |
| `-h`, `--help` | Display CLI usage |

### Optional Environment Controls

| Variable | Default | Effect When Enabled (`1` / `true` / `yes` / `on`) |
| :--- | :--- | :--- |
| `WIN_WRAP_MIRROR_SITE_PACKAGES` | Off (`0`) | Includes global `Lib\site-packages` when staging `%LOCALAPPDATA%\win_wrap\py_mirror` (cached separately under `|sp=1`) |
| `WIN_WRAP_DISABLE_SESSION_POOL` | Off (`0`) | Disables background pre-warm & async retirement for `isolate_session=True`, forcing synchronous profile creation and deletion |

---

## 7. Self-Test and Diagnostic Suite

[tests/test_win_sandbox.py](tests/test_win_sandbox.py) is the self-test suite (**`202` verification checks** in `v0.1.2`, expected `PASS=202 FAIL=0 SKIP=0`), [run_win_sandbox_check.py](run_win_sandbox_check.py) is the diagnostic runner that collects host telemetry, executes `tests/test_win_sandbox.py`, and writes a redacted report (`win_sandbox_report_py<XY>[_N].txt`), [run_win_sandbox_field_test.py](run_win_sandbox_field_test.py) runs **17 real-world field checks** (`PASS=17 FAIL=0 SKIP=0`, `win_sandbox_field_report_py<XY>[_N].txt`), and [RUN_ME.bat](RUN_ME.bat) (runs `run_win_sandbox_check.py --all-pythons` automatically; pass `--no-pause` in CI/scripts) discovers all Python `3.10–3.15` installs even off `PATH`:

| Category Range | Coverage |
| :--- | :--- |
| **A-1 to A-4** | Win32 x64 structs vs. Windows SDK, `0xFF` UI constants, 39 Win32 64-bit pointer signatures, AST stdlib-only audit |
| **A-5 to A-8** | Env blocks/pure-Python CRT quoting/`path_map`/fail-closed protected-root guards (`GetWindowsDirectoryW` + missing `USERPROFILE`), mocked kernel byte-level launch order, `CancelIoEx` & zero-leak fail-closed behavior |
| **A-9 to A-12** | Timeouts/bounded capture, `run_python_core` contract, process runner & CLI, `%TEMP%` locks, `_AclPathLock` (`WAIT_ABANDONED`), ancestor dedup, `\??\` / `\\.\` / `C:foo` / ADS raw-path guard, pre-ACL PE `MZ` & `pyvenv.cfg` guard, shared-mode ACL rollback on `CreateProcessW` failure, fail-closed `--cwd`, ephemeral pool drain, 8.3 & NTFS junction (`0x0400`) rejection |
| **A-13 to A-15** | `STATE_DIR` / lean `py_mirror` (`site-packages` opt-in) / crash-safe `pyvenv.cfg` recovery, `--mcp` JSON-RPC `oneOf` / frozen `--python` / `longest-prefix` `command[0]` & `pyvenv.cfg` allowlist / shared-mode `stderr` warning / `2025-06-18` batch rejection / ADS & `\??\` / 8.3 policy, `0.1.2` PEP 639 packaging & non-mutating `win_wrap` import |
| **B & B-MCP** | Live AppContainer confinement (resilient per-scenario runner): TCP/UDP/loopback blocks, OOM & fork-bomb kills, `%USERPROFILE%`, live `mklink /J` junction rejection & `4g)` junction-in-`--bind` ACL inheritance non-propagation guard, live MCP forged `pyvenv.cfg` & `command[0]` exploit regression tests, CLI `stdin`/UTF-8/ADS/`\??\`, 4-thread `isolate_session` + nested Arabic `.venv` DACL concurrency, `7a`/`7b` benchmarks, `venv`, cleanup |

---

## 8. Post-Optimization Empirical Results: Windows 11 and Windows 10

> [!NOTE]
> **Single Source of Truth for Benchmarks**: All detailed latency, memory, and cross-OS throughput figures live in this section (other docs link here rather than duplicating numbers). The 8-environment Windows 10 & 11 tables below were recorded on `v0.1.1` (`196/196` + `17/17`, plus standalone PyInstaller `--onedir` `wwrap.exe` at `17.17 MiB` / `53` files / `~140 ms` warm from a Python-less `.NET 10` host). `v0.1.2` keeps the `_execute` hot path unchanged and expands `tests/test_win_sandbox.py` to `202` checks (`+6` checks).

All measurements were collected under non-admin user accounts (`Administrator: False`) using local workloads and closed `127.0.0.1` loopback sinks with zero external network traffic.

### A. Cross-OS & Multi-Python Verification Matrix (`196/196` + `17/17` Across All 8 Environments)

| OS & Install Type | Python | Exec Mode (Stage 5) | Check / Time | `7a` Shared Overhead | `7b` Pure `cmd` ISO | `7b` Py ISO (Warm) | Field (`17`) / Time |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Win11 x64** (`User AppData`) | `3.13.15` | Direct -> lean `py_mirror` (iso) | `196/0` | **`+12.8 ms`** (`36.5` vs `23.7`) | **`+24.1 ms`** (`38.7`) | **`+27.7 ms`** (`51.4`)* | `17/0` (`14.0s`) |
| **Win10 x64** (`Custom C:\`) | `3.10.11` | `py_mirror` (both modes) | `196/0` (`35s`) | `+27.9 ms` (`60.5` vs `32.6`) | `+40.5 ms` (`53.3`) | `+45.8 ms` (`78.4`) | `17/0` (`19.3s`) |
| **Win10 x64** (`Custom C:\`) | `3.11.9` | `py_mirror` (both modes) | `196/0` (`33s`) | `+27.3 ms` (`54.0` vs `26.7`) | `+39.1 ms` (`51.4`) | `+43.8 ms` (`70.5`) | `17/0` (`17.5s`) |
| **Win10 x64** (`Custom C:\` #1) | `3.12.10` | `py_mirror` (both modes) | `196/0` (`34s`) | `+27.1 ms` (`55.9` vs `28.8`) | `+37.6 ms` (`49.8`) | `+44.8 ms` (`73.7`) | `17/0` (`18.0s`) |
| **Win10 x64** (`Custom C:\` #2) | `3.12.10` | `py_mirror` (both modes) | `196/0` (`34s`) | `+27.5 ms` (`56.1` vs `28.6`) | `+39.0 ms` (`51.3`) | `+50.1 ms` (`78.7`) | `17/0` (`18.0s`) |
| **Win10 x64** (`Custom C:\`) | `3.14.10` | `py_mirror` (both modes) | `196/0` (`35s`) | `+26.7 ms` (`60.4` vs `33.7`) | `+38.7 ms` (`51.1`) | `+47.4 ms` (`81.1`) | `17/0` (`18.3s`) |
| **Win10 x64** (`Custom C:\`) | `3.15.2` | `py_mirror` (both modes) | `196/0` (`35s`) | `+27.2 ms` (`57.8` vs `30.7`) | `+40.0 ms` (`53.0`) | `+44.7 ms` (`75.4`) | `17/0` (`18.2s`) |
| **Win10 x64** (`pymanager`) | `3.15.2` | Direct (shared) / `py_mirror` (iso) | `196/0` (`35s`) | `+25.9 ms` (`56.2` vs `30.3`) | `+38.8 ms` (`50.9`) | `+2000.0 ms` (`2030.3` cold -> `95.28` warm) | `17/0` (`18.6s`) |

*\*With lean `py_mirror` (`site-packages` excluded by default), cold mirror creation on this Win11 host dropped from `11,488` files / `395 MB` (`~84 s`) to `825` files / `38.67 MB` (`~7.9 s`).*

### B. Windows 11 (`Python 3.13.15`) Multi-Binary, Profiling & MCP Telemetry (`14.0s` Field Run)

#### 1. Multi-Binary Field Benchmarks (`run_win_sandbox_field_test.py`)

| Workload (10 warm runs; `py_iso` n=3; `py_cli` n=5) | Raw Host Mean | Shared Sandboxed Mean | Shared Delta | `isolate_session` / CLI Mean |
| :--- | :--- | :--- | :--- | :--- |
| **Python 3.13.15 (2000x SHA-256)** | `35.56 ms` (`p50 34.49`, `p95 38.45`) | **`51.66 ms`** (`p50 51.13`, `p95 54.41`) | **`+16.10 ms`** | **`73.86 ms`** (`iso`, `p95 71.79`) / **`166.85 ms`** (`CLI`*) |
| **Windows `cmd.exe` Shell** | `12.64 ms` (`p50 12.57`, `p95 12.94`) | **`25.64 ms`** (`p50 25.50`, `p95 26.62`) | **`+13.00 ms`** | **`37.53 ms`** (`p50 36.82`, `p95 39.05`) |
| **Native `curl.exe --version`** | `10.95 ms` (`p50 10.89`, `p95 11.12`) | **`23.99 ms`** (`p50 23.43`, `p95 25.43`) | **`+13.04 ms`** | **`36.42 ms`** (`p50 35.34`, `p95 43.75`) |
| **Native `tar.exe` (150 KB archive)** | `13.73 ms` (`p50 13.80`, `p95 14.31`) | **`26.44 ms`** (`p50 25.20`, `p95 28.30`) | **`+12.71 ms`** | **`51.66 ms`** (`p50 50.85`, `p95 52.22`) |
| **20-call stdio MCP Burst (`tools/call`)** | - | **`38.87 ms`** / call (`p50 36.94`, `p95 38.49`) | - | **`25.72 calls/s`** (`0.778 s` total), `19.88 MB` WS (`12.24 MB` private) |
| **4 Parallel Sandboxed Workers** | - | **`96.32 ms` total** | - | All 4 exited `0` concurrently |

*\*`CLI` timing includes spawning an outer `python.exe -m win_wrap` host process; lazy stdlib imports cut `import win_sandbox` from `261.89 ms` to `82.30 ms` (`3.2x` faster) and direct script CLI from `358.68 ms` to `124.33 ms` (`2.9x` faster).*

#### 2. Measured Overhead Breakdown & Before/After Profiling (Win11 `Python 3.13.15`)

| Task / Metric | Before Optimization | After Optimization | Notes & Cost Distribution |
| :--- | :--- | :--- | :--- |
| **`import win_sandbox` / `import win_wrap`** | `261.89 ms` / `188.32 ms` | **`82.30 ms`** / **`86.89 ms`** | **`3.2x`** / **`2.2x`** faster (lazy `json`/`shutil`/`tempfile`, zero `re`/`subprocess`, fast `_resolve_state_dir`) |
| **CLI (`python -B lib/win_sandbox.py` / `-m win_wrap`)** | `358.68 ms` / `187.94 ms` | **`124.33 ms`** / **`153.59–166.85 ms`** | **`2.9x`** faster direct script; lazy stdlib imports cut module CLI overhead |
| **Shared Sandbox Overhead (`~12.7–13.0 ms` delta)** | `path_validate 2.17 ms`, `unrecord/rmdir 0.96 ms` | **`path_validate 0.39 ms`, `unrecord/rmdir 0.40 ms`** | `~75%` of total delta is irreducible Windows kernel AppContainer `CreateProcessW` (`~4.4 ms`) + container init/teardown; Python side `< 2 ms` |
| **`isolate_session=True` (`cmd.exe`, `cwd=None`)** | `102.96 ms` (`47.3 ms` sync profile/fsync lifecycle) | **`33.21 ms`** (`med 31.79 ms`, `+5.2 ms` over shared) | **`3.1x`** faster via 3-slot pre-warm pool + async profile retirement |
| **`isolate_session=True` (Persistent `cwd`: `cmd` / `curl` / `tar`)** | `50.00` / `47.07` / `51.82 ms` | **`37.53`** / **`36.42`** / **`51.66 ms`** | Sync host ACE revoke + instant `unlink` + async profile delete |
| **`py_mirror` Cold Staging (Win11 Dev Host)** | `11,488` files / `395 MB` / `~84 s` | **`825` files / `38.67 MB` / `~7.9 s`** | **`>10x`** faster, **`-93%`** files, **`-90%`** disk (`Lib\site-packages` excluded by default) |
| **`--mcp` Server RAM / CPU Lifecycle** | `19.80 MB` WS (`11.36 MB` priv), `24.01/s` | **`17.84 -> 19.88 MB` WS (`11.85 -> 12.24 MB` priv, `24.61 MB` peak)** | **`25.72 calls/s`** (`0.778 s` for 20 calls; CPU `125.0 ms` idle -> `296.88 ms` burst -> `343.75 ms` post-attack) |
| **Field `venv` / Exfiltration / Attacks (Win11)** | `venv` + exfil + `71 ms` mem bomb | **`venv` create `9.05 ms` (`396.5 ms` probe); exfil `75.83 -> 613.08 ms` (`0 B`); mem bomb `66 ms`; CPU kill `2.02 s`** | Full `17/17` suite finished in **`14.0 s`** |

### C. Windows 10 Multi-Version Field Benchmarks (`3.10.11` to `3.15.2`, 7 Installs Across 5 Versions)

| Python | `venv` create | Exfil Raw -> Sbx | Py Raw -> Shared -> Iso -> CLI | `cmd` Raw / Sh / Iso | `curl` Raw / Sh / Iso | `tar` Raw / Sh / Iso | MCP 20-call Rate | MCP RAM Idle -> Attack (Peak) | Mem Bomb / CPU Kill | 4 Parallel |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`3.10.11`** | `14.93 ms` | `166.44` -> `693.51 ms` | `69.65` -> `95.98` -> `115.35` -> `278.48 ms` | `9.77` / `34.35` / `45.05 ms` | `10.84` / `34.42` / `45.10 ms` | `13.24` / `34.99` / `53.57 ms` | **`11.05/s`** (`90.49 ms` / `1.810 s`) | `15.06` -> `16.74` (`23.34` MB, `9.98` priv) | `92 ms` / `2.02 s` | `160.01 ms` |
| **`3.11.9`** | `16.93 ms` | `138.21` -> `672.26 ms` | `40.24` -> `68.11` -> `92.21` -> `221.78 ms` | `10.20` / `34.14` / `44.53 ms` | `11.07` / `36.39` / `44.46 ms` | `17.11` / `48.63` / `52.37 ms` | **`16.31/s`** (`61.29 ms` / `1.226 s`) | `15.14` -> `17.01` (`23.16` MB, `11.50` priv) | `65 ms` / `2.02 s` | `129.12 ms` |
| **`3.12.10` #1** | `15.15 ms` | `161.46` -> `730.01 ms` | `41.95` -> `69.96` -> `93.72` -> `264.84 ms` | `9.93` / `34.29` / `44.43 ms` | `10.99` / `34.01` / `49.47 ms` | `12.95` / `34.73` / `49.26 ms` | **`16.21/s`** (`61.66 ms` / `1.233 s`) | `16.48` -> `17.99` (`22.53` MB, `12.25` priv) | `63 ms` / `2.02 s` | `126.20 ms` |
| **`3.12.10` #2** | `16.79 ms` | `159.42` -> `706.03 ms` | `42.36` -> `69.97` -> `89.90` -> `265.29 ms` | `9.97` / `34.13` / `44.41 ms` | `11.04` / `34.27` / `45.03 ms` | `13.03` / `34.73` / `50.21 ms` | **`16.04/s`** (`62.33 ms` / `1.247 s`) | `15.75` -> `17.54` (`23.40` MB, `11.63` priv) | `64 ms` / `2.02 s` | `130.20 ms` |
| **`3.14.10`** | `18.27 ms` | `175.92` -> `702.16 ms` | `48.20` -> `74.26` -> `93.38` -> `239.39 ms` | `10.49` / `33.95` / `45.03 ms` | `10.72` / `34.09` / `44.83 ms` | `13.04` / `34.53` / `49.39 ms` | **`15.38/s`** (`65.01 ms` / `1.300 s`) | `17.55` -> `18.98` (`24.57` MB, `11.50` priv) | `278 ms` / `2.02 s` | `129.12 ms` |
| **`3.15.2` #1** | `18.92 ms` | `165.97` -> `694.24 ms` | `46.82` -> `74.23` -> `94.75` -> `225.04 ms` | `10.84` / `34.00` / `43.86 ms` | `10.71` / `34.01` / `50.41 ms` | `13.03` / `34.42` / `47.28 ms` | **`15.32/s`** (`65.27 ms` / `1.306 s`) | `17.73` -> `19.38` (`25.40` MB, `11.92` priv) | `256 ms` / `2.01 s` | `137.21 ms` |
| **`3.15.2` #2** | `24.21 ms` | `164.93` -> `756.61 ms` | `46.84` -> `74.69` -> `95.28` -> `236.94 ms` | `9.85` / `33.96` / `44.57 ms` | `10.98` / `34.42` / `44.49 ms` | `13.05` / `35.22` / `49.57 ms` | **`15.17/s`** (`65.93 ms` / `1.319 s`) | `18.38` -> `20.05` (`25.53` MB, `12.71` priv) | `440 ms` / `2.02 s` | `148.27 ms` |

### D. Native Binary & Python Escape Containment Verification (All 8 Environments)

- **`venv`**: Verified shared, `isolate_session=True`, and CLI runs with matching `sys.prefix`; `max_processes=1` returns `rc=101`.
- **Spyware/Exfiltration & Native `.exe`**: Blocked host secrets, redirected `%USERPROFILE%`, blocked real profile listing/canary reads/outside writes, blocked `curl.exe` & Python loopback (`0` connections, `0` bytes vs `172` bytes raw), and trapped `reg.exe` writes inside virtual `HKCU`.
- **5 Adversarial MCP Attacks**: Stopped secret/socket exfiltration (`0` bytes), aborted `1.2 GB` memory bomb under `256 MB` (`66 ms` Win11; `63–440 ms` Win10), capped 10-child fork bomb at `spawned=1`, killed CPU loop (`2.01–2.02 s`, `rc=124`), and refused `..\` path traversal pre-launch.
