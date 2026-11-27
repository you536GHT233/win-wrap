[English](WIN_SANDBOX.md) | [Arabic version](WIN_SANDBOX.ar.md) · [Home](README.md) · [Beginner & API Manual](USAGE.md) · [MCP & Multi-Language Hooks](INTEGRATION_HOOKS_WIN.md) · [Security Policy](SECURITY.md)

# Deep Technical Architecture & Reference `Win-wrap` (`wwrap`) — `v0.1.0`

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
| **Dependencies & Size** | `~100–200 KB` C binary (`libc`, `CONFIG_USER_NS`) | **Python stdlib only (zero runtime packages; 38 Win32 API calls)** | Daemon + gigabyte disk images |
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

- **Tested Platforms & Disclaimer**: Verified under non-admin accounts on **Windows 11 (`x64`, `Python 3.13.15`: `PASS=188 FAIL=0` + `PASS=17 FAIL=0`)** and **Windows 10 (`x64`, 7 Python installs `3.10.11–3.15.2`, prior run: `PASS=165 FAIL=0` + `PASS=17 FAIL=0`)** covering `%LOCALAPPDATA%`, custom `C:\`, `venv` (`max_processes >= 2`), Node.js v24 as an external `--mcp` host, and standalone PyInstaller `--onedir` `wwrap.exe` (`17.17 MiB`, `~140 ms` warm from a Python-less `.NET 10` host). Provided "AS IS" under the [MIT License](LICENSE); always run `python -B run_win_sandbox_check.py` and `python -B run_win_sandbox_field_test.py` (or [RUN_ME.bat](RUN_ME.bat)) on target machines before production deployment.
- **Kernel Boundaries & Win32 Error Codes**: Shares the host kernel and system directories readable by `ALL APPLICATION PACKAGES` (`S-1-15-2-1` such as `C:\Windows\System32` and `C:\Program Files`, not Linux namespaces or hypervisor VMs); cannot nest inside an already-confined AppContainer (`error 87`); rejects `\??\`, `\\.\`, `\\?\UNC\`, `\\?\Volume`, drive-relative `C:foo`, NTFS ADS (`:stream`), NUL bytes, and explicit nonexistent `--cwd` pre-launch with `EXIT_SANDBOX` (`125`); long paths (`> 260` chars) work in `--bind`/`--ro-bind` when `LongPathsEnabled=1` and fail closed with `rc=125` (`Win32 error 267`) in `--cwd` due to Windows' `CreateProcessW` `lpCurrentDirectory` limit; non-Python `.exe` targets grant `READ_MASK` (`0x001200A9`) strictly on `[exe]` unless `--ro-bind` / `read_dirs` covers sibling DLLs (missing sibling DLL fails with `0xC0000135` or `0xC0000142` and suggests `--ro-bind`, whereas `0xC0000142` on an already-bound directory identifies `USER32.dll`/`SHELL32.dll`/`WinSta0` AppContainer incompatibility); GUI/`user32.dll`/profile/WMI-dependent tools (including `node.exe` as a guest—Node.js is supported as an **external host** calling `wwrap`/`--mcp`—interactive `powershell.exe`, `pwsh.exe`, `certutil.exe`, `robocopy.exe`, `where.exe`, and WMI `platform.*` queries) are unsupported and may fail init (`0xC0000142` / `0x8007045A` / `0xC06D007E`) under AppContainer / `JOB_OBJECT_UILIMIT_ALL` (`0xFF`)—especially on Windows 10—even if minimal non-interactive calls like `powershell.exe -NoProfile` or `platform.system()` succeed on newer Windows 11 / Python 3.13+ builds, whereas console binaries and `os.name` / `sys.platform` work reliably across versions. In shared mode (`win_sandbox.v1`), `--ro-bind` grants inheritable `(OI)(CI)(RX)` ACEs that stay cached until `--cleanup` (and if `--cleanup` deletes `win_sandbox.v1` externally, the engine rebuilds the shared profile once automatically on `Win32 error 2`); launch `--mcp` with `--isolate-session` for strict per-call ACL revocation backed by the pre-warmed ephemeral pool, ancestor deduplication, and `_AclPathLock` (and pass `--python <path>` when running frozen `wwrap.exe --mcp` to enable `run_sandboxed_python`).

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
| `-V`, `--version` | Print `win-wrap 0.1.0` and exit |
| `-h`, `--help` | Display CLI usage |

### Optional Environment Controls

| Variable | Default | Effect When Enabled (`1` / `true` / `yes` / `on`) |
| :--- | :--- | :--- |
| `WIN_WRAP_MIRROR_SITE_PACKAGES` | Off (`0`) | Includes global `Lib\site-packages` when staging `%LOCALAPPDATA%\win_wrap\py_mirror` (cached separately under `|sp=1`) |
| `WIN_WRAP_DISABLE_SESSION_POOL` | Off (`0`) | Disables background pre-warm & async retirement for `isolate_session=True`, forcing synchronous profile creation and deletion |

---

## 7. Self-Test and Diagnostic Suite

[run_win_sandbox_check.py](run_win_sandbox_check.py) executes **188 verification checks** (`PASS=188 FAIL=0 SKIP=0`, writing redacted `win_sandbox_report_py<XY>[_N].txt`), [run_win_sandbox_field_test.py](run_win_sandbox_field_test.py) runs **17 real-world field checks** (`PASS=17 FAIL=0 SKIP=0`, `win_sandbox_field_report_py<XY>[_N].txt`), and [RUN_ME.bat](RUN_ME.bat) (`--all-pythons`, optional `--no-pause`) discovers all Python `3.10–3.15` installs even off `PATH`:

| Category Range | Coverage |
| :--- | :--- |
| **A-1 to A-4** | Win32 x64 structs vs. Windows SDK, `0xFF` UI constants, 38 Win32 64-bit pointer signatures, AST stdlib-only audit |
| **A-5 to A-8** | Env blocks/pure-Python CRT quoting/`path_map`/guards, mocked kernel byte-level launch order, `CancelIoEx` & zero-leak fail-closed behavior |
| **A-9 to A-12** | Timeouts/bounded capture, `run_python_core` contract, process runner & CLI, `%TEMP%` locks, `_AclPathLock` (`WAIT_ABANDONED`), ancestor dedup, `\??\` / `\\.\` / `C:foo` / ADS raw-path guard, fail-closed `--cwd`, ephemeral pool drain, 8.3 & NTFS junction (`0x0400`) rejection |
| **A-13 to A-15** | `STATE_DIR` / lean `py_mirror` (`site-packages` opt-in) / crash-safe `pyvenv.cfg` recovery, `--mcp` JSON-RPC `oneOf` / frozen `--python` / ADS & `\??\` / 8.3 policy, `0.1.0` & non-mutating `win_wrap` import |
| **B & B-MCP** | Live AppContainer confinement: TCP/UDP/loopback blocks, OOM & fork-bomb kills, `%USERPROFILE%` & live `mklink /J` junction blocks, CLI `stdin`/UTF-8/ADS/`\??\`, 4-thread `isolate_session` + nested Arabic `.venv` DACL concurrency, `7a`/`7b` benchmarks, `venv`, cleanup |

---

## 8. Post-Optimization Empirical Results: Windows 11 and Windows 10

All measurements were collected under non-admin user accounts (`Administrator: False`) using local workloads and closed `127.0.0.1` loopback sinks with zero external network traffic.

### A. Cross-OS & Multi-Python Verification Matrix (`188/188` Win11; `165/165` Win10 prior run + `17/17`)

| OS & Install Type | Python | Exec Mode (Stage 5) | Check / Time | `7a` Shared Overhead | `7b` Pure `cmd` ISO | `7b` Py ISO (Warm) | Field (`17`) / Time |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Win11 x64** (`User AppData`) | `3.13.15` | Direct -> lean `py_mirror` (iso) | `188/0` | **`+14.4 ms`** (`41.6` vs `27.2`) | **`+28.7 ms`** (`46.1`) | **`+35.2 ms`** (`62.5`)* | `17/0` (`13.4s`) |
| **Win10 x64** (`Custom C:\`) | `3.10.11` | `py_mirror` (both modes) | `165/0` (`27s`) | `+26.5 ms` (`58.9` vs `32.4`) | `+50.7 ms` (`63.5`) | `+60.7 ms` (`93.1`) | `17/0` (`22.6s`) |
| **Win10 x64** (`Custom C:\`) | `3.11.9` | `py_mirror` (both modes) | `165/0` (`26s`) | `+25.8 ms` (`52.3` vs `26.5`) | `+55.8 ms` (`68.6`) | `+59.3 ms` (`85.7`) | `17/0` (`21.0s`) |
| **Win10 x64** (`Custom C:\` #1) | `3.12.10` | `py_mirror` (both modes) | `165/0` (`27s`) | `+25.0 ms` (`54.7` vs `29.6`) | `+54.4 ms` (`66.5`) | `+54.8 ms` (`84.4`) | `17/0` (`22.1s`) |
| **Win10 x64** (`Custom C:\` #2) | `3.12.10` | `py_mirror` (both modes) | `165/0` (`27s`) | `+25.2 ms` (`56.2` vs `30.9`) | `+52.6 ms` (`64.8`) | `+58.6 ms` (`89.6`) | `17/0` (`21.3s`) |
| **Win10 x64** (`Custom C:\`) | `3.14.10` | `py_mirror` (both modes) | `165/0` (`28s`) | `+25.6 ms` (`61.9` vs `36.4`) | `+56.3 ms` (`68.6`) | `+50.6 ms` (`87.0`) | `17/0` (`23.6s`) |
| **Win10 x64** (`Custom C:\`) | `3.15.2` | `py_mirror` (both modes) | `165/0` (`27s`) | `+27.2 ms` (`57.4` vs `30.2`) | `+50.7 ms` (`63.1`) | `+54.4 ms` (`84.6`) | `17/0` (`23.0s`) |
| **Win10 x64** (`pymanager`) | `3.15.2` | Direct (shared) / `py_mirror` (iso) | `165/0` (`32s`) | `+24.2 ms` (`55.3` vs `31.1`) | `+57.5 ms` (`69.4`) | `+1953.4 ms` (`1984.5` cold -> `110.95` warm) | `17/0` (`23.6s`) |

*\*With lean `py_mirror` (`site-packages` excluded by default), cold mirror creation on this Win11 host dropped from `11,488` files / `395 MB` (`~84 s`) to `825` files / `38.67 MB` (`~7.9 s`).*

### B. Windows 11 (`Python 3.13.15`) Multi-Binary, Profiling & MCP Telemetry (`13.8s` Field Run)

#### 1. Multi-Binary Field Benchmarks (`run_win_sandbox_field_test.py`)

| Workload (10 warm runs; `py_iso` n=3; `py_cli` n=5) | Raw Host Mean | Shared Sandboxed Mean | Shared Delta | `isolate_session` / CLI Mean |
| :--- | :--- | :--- | :--- | :--- |
| **Python 3.13.15 (2000x SHA-256)** | `38.29 ms` (`p50 35.07`, `p95 44.86`) | **`51.26 ms`** (`p50 50.61`, `p95 53.33`) | **`+12.97 ms`** | **`70.15 ms`** (`iso`, `p95 71.54`) / **`153.59 ms`** (`CLI`*, down from `187.94 ms`) |
| **Windows `cmd.exe` Shell** | `13.05 ms` (`p50 13.00`, `p95 13.42`) | **`26.25 ms`** (`p50 26.08`, `p95 27.36`) | **`+13.20 ms`** | **`35.73 ms`** (`p50 36.19`, `p95 37.69`; down from `50.00 ms`) |
| **Native `curl.exe --version`** | `11.29 ms` (`p50 11.26`, `p95 11.80`) | **`24.27 ms`** (`p50 24.08`, `p95 25.45`) | **`+12.98 ms`** | **`34.25 ms`** (`p50 34.19`, `p95 35.66`; down from `47.07 ms`) |
| **Native `tar.exe` (150 KB archive)** | `13.88 ms` (`p50 13.75`, `p95 14.27`) | **`25.02 ms`** (`p50 24.86`, `p95 25.82`) | **`+11.14 ms`** | **`42.76 ms`** (`p50 40.85`, `p95 48.60`; down from `51.82 ms`) |
| **20-call stdio MCP Burst (`tools/call`)** | - | **`40.18 ms`** / call (`p50 37.88`, `p95 42.88`) | - | **`24.88 calls/s`** (`0.804 s` total), `19.68 MB` WS (`11.25 MB` private) |
| **4 Parallel Sandboxed Workers** | - | **`97.19 ms` total** | - | All 4 exited `0` concurrently |

*\*`CLI` timing (`153.59 ms`) includes spawning an outer `python.exe -m win_wrap` host process; lazy stdlib imports cut `import win_sandbox` from `261.89 ms` to `82.30 ms` (`3.2x` faster) and direct script CLI from `358.68 ms` to `124.33 ms` (`2.9x` faster).*

#### 2. Measured Overhead Breakdown & Before/After Profiling (Win11 `Python 3.13.15`)

| Task / Metric | Before Optimization | After Optimization | Notes & Cost Distribution |
| :--- | :--- | :--- | :--- |
| **`import win_sandbox` / `import win_wrap`** | `261.89 ms` / `188.32 ms` | **`82.30 ms`** / **`86.89 ms`** | **`3.2x`** / **`2.2x`** faster (lazy `json`/`shutil`/`tempfile`, zero `re`/`subprocess`, fast `_resolve_state_dir`) |
| **CLI (`python -B lib/win_sandbox.py` / `-m win_wrap`)** | `358.68 ms` / `187.94 ms` | **`124.33 ms`** / **`153.59 ms`** | **`2.9x`** faster direct script; **`-18.3%`** module CLI (`-34.35 ms`) |
| **Shared Sandbox Overhead (`~11.1–13.2 ms` delta)** | `path_validate 2.17 ms`, `unrecord/rmdir 0.96 ms` | **`path_validate 0.39 ms`, `unrecord/rmdir 0.40 ms`** | `~75%` of total delta is irreducible Windows kernel AppContainer `CreateProcessW` (`~4.4 ms`) + container init/teardown; Python side `< 2 ms` |
| **`isolate_session=True` (`cmd.exe`, `cwd=None`)** | `102.96 ms` (`47.3 ms` sync profile/fsync lifecycle) | **`33.21 ms`** (`med 31.79 ms`, `+5.2 ms` over shared) | **`3.1x`** faster via 3-slot pre-warm pool + async profile retirement |
| **`isolate_session=True` (Persistent `cwd`: `cmd` / `curl` / `tar`)** | `50.00` / `47.07` / `51.82 ms` | **`35.73`** / **`34.25`** / **`42.76 ms`** | **`-28.5%`** / **`-27.2%`** / **`-17.5%`** (sync host ACE revoke + instant `unlink` + async profile delete) |
| **`py_mirror` Cold Staging (Win11 Dev Host)** | `11,488` files / `395 MB` / `~84 s` | **`825` files / `38.67 MB` / `~7.9 s`** | **`>10x`** faster, **`-93%`** files, **`-90%`** disk (`Lib\site-packages` excluded by default) |
| **`--mcp` Server RAM / CPU Lifecycle** | `19.80 MB` WS (`11.36 MB` priv), `24.01/s` | **`17.46 -> 19.68 MB` WS (`11.14 -> 11.25 MB` priv, `21.80 MB` peak)** | **`24.88 calls/s`** (`0.804 s` for 20 calls; CPU `93.75 ms` idle -> `203.12 ms` burst -> `234.38 ms` post-attack) |
| **Field `venv` / Exfiltration / Attacks (Win11)** | `venv` + exfil + `71 ms` mem bomb | **`venv` create `11.17 ms` (`385.52 ms` probe); exfil `70.74 -> 613.67 ms` (`0 B`); mem bomb `67 ms`; CPU kill `2.01 s`** | Full `17/17` suite finished in **`13.8 s`** (down from `14.3 s`) |

### C. Windows 10 Multi-Version Field Benchmarks (`3.10.11` to `3.15.2`, 7 Installs)

| Python | `venv` create | Exfil Raw -> Sbx | Py Raw -> Shared -> Iso -> CLI | `cmd` Raw / Sh / Iso | `curl` Raw / Sh / Iso | `tar` Raw / Sh / Iso | MCP 20-call Rate | MCP RAM Idle -> Attack (Peak) | Mem Bomb / CPU Kill | 4 Parallel |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`3.10.11`** | `14.29 ms` | `195.37` -> `712.39 ms` | `70.59` -> `96.79` -> `134.03` -> `353.47 ms` | `10.98` / `35.38` / `63.42 ms` | `10.85` / `34.17` / `59.58 ms` | `12.90` / `34.55` / `67.57 ms` | **`10.99/s`** (`90.96 ms` / `1.819 s`) | `15.20` -> `16.98` (`18.42` MB, `11.91` priv) | `95 ms` / `2.02 s` | `160.62 ms` |
| **`3.11.9`** | `18.83 ms` | `136.51` -> `667.46 ms` | `40.20` -> `66.53` -> `98.61` -> `319.43 ms` | `9.80` / `35.24` / `62.26 ms` | `10.51` / `34.17` / `60.39 ms` | `12.98` / `34.65` / `65.68 ms` | **`17.03/s`** (`58.72 ms` / `1.175 s`) | `16.34` -> `18.00` (`20.02` MB, `11.20` priv) | `62 ms` / `2.02 s` | `117.45 ms` |
| **`3.12.10` #1** | `23.83 ms` | `161.13` -> `690.39 ms` | `42.04` -> `68.24` -> `102.10` -> `368.90 ms` | `11.13` / `35.58` / `61.16 ms` | `10.68` / `34.05` / `59.25 ms` | `12.92` / `34.20` / `63.92 ms` | **`16.37/s`** (`61.08 ms` / `1.222 s`) | `16.91` -> `18.56` (`19.52` MB, `11.61` priv) | `65 ms` / `2.01 s` | `122.79 ms` |
| **`3.12.10` #2** | `19.04 ms` | `163.55` -> `696.56 ms` | `43.12` -> `68.55` -> `107.09` -> `368.29 ms` | `11.11` / `36.49` / `63.41 ms` | `10.99` / `33.99` / `65.94 ms` | `12.97` / `34.08` / `67.34 ms` | **`16.28/s`** (`61.41 ms` / `1.228 s`) | `16.83` -> `18.56` (`19.27` MB, `11.64` priv) | `66 ms` / `2.01 s` | `125.38 ms` |
| **`3.14.10`** | `20.59 ms` | `181.94` -> `705.82 ms` | `49.43` -> `72.24` -> `111.83` -> `407.60 ms` | `10.03` / `35.26` / `61.56 ms` | `10.43` / `33.89` / `60.52 ms` | `12.91` / `34.07` / `64.87 ms` | **`15.63/s`** (`63.99 ms` / `1.280 s`) | `18.82` -> `20.41` (`21.93` MB, `13.64` priv) | `333 ms` / `2.52 s` | `135.52 ms` |
| **`3.15.2` #1** | `18.90 ms` | `164.24` -> `689.40 ms` | `48.21` -> `73.45` -> `104.99` -> `395.33 ms` | `11.39` / `34.78` / `60.73 ms` | `10.66` / `33.63` / `59.47 ms` | `13.03` / `33.71` / `73.63 ms` | **`15.58/s`** (`64.17 ms` / `1.284 s`) | `18.90` -> `20.62` (`21.65` MB, `12.95` priv) | `255 ms` / `2.02 s` | `137.27 ms` |
| **`3.15.2` #2** | `17.48 ms` | `164.16` -> `716.25 ms` | `48.92` -> `73.28` -> `110.95` -> `397.23 ms` | `10.18` / `35.58` / `60.96 ms` | `10.57` / `34.82` / `60.96 ms` | `12.82` / `34.35` / `67.43 ms` | **`15.43/s`** (`64.81 ms` / `1.296 s`) | `18.96` -> `20.66` (`22.23` MB, `13.03` priv) | `389 ms` / `2.43 s` | `135.88 ms` |

### D. Native Binary & Python Escape Containment Verification (All 8 Environments)

- **`venv`**: Verified shared, `isolate_session=True`, and CLI runs with matching `sys.prefix`; `max_processes=1` returns `rc=101`.
- **Spyware/Exfiltration & Native `.exe`**: Blocked host secrets, redirected `%USERPROFILE%`, blocked real profile listing/canary reads/outside writes, blocked `curl.exe` & Python loopback (`0` connections, `0` bytes vs `172` bytes raw), and trapped `reg.exe` writes inside virtual `HKCU`.
- **5 Adversarial MCP Attacks**: Stopped secret/socket exfiltration (`0` bytes), aborted `1.2 GB` memory bomb under `256 MB` (`67 ms` Win11; `62–389 ms` Win10), capped 10-child fork bomb at `spawned=1`, killed CPU loop (`2.01–2.52 s`, `rc=124`), and refused `..\` path traversal pre-launch.
