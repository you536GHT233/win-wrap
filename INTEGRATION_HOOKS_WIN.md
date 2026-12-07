[English](INTEGRATION_HOOKS_WIN.md) | [Arabic version](INTEGRATION_HOOKS_WIN.ar.md) · [Home](README.md) · [Beginner & API Manual](USAGE.md) · [Technical Architecture](WIN_SANDBOX.md) · [Security Policy](SECURITY.md)

# Complete Integration Guide `Win-wrap` (`wwrap`) — `v0.1.2`

### Four production-ready integration surfaces: AI Agent MCP stdio tools (`--mcp`), direct Python library API, orchestrator drop-in hooks, and standalone zero-Python `wwrap.exe` bundling for C#, Rust, Go, C++, and Node.js.

Requires zero external packages (**Python `3.10`–`3.15`**, stdlib + `ctypes` only, 39 bound Win32 functions; see **[WIN_SANDBOX.md §8](WIN_SANDBOX.md#8-post-optimization-empirical-results-windows-11-and-windows-10)** for the full Windows 10 & 11 verification matrix and performance benchmarks).

---

## Table of Contents

1. [Quick Integration Selector](#quick-integration-selector)
2. [1. Built-in Zero-Dependency MCP Server](#1-built-in-zero-dependency-mcp-server)
3. [2. Python Library Integration](#2-python-library-integration)
4. [3. Drop-in Hook for Agent Code Runners](#3-drop-in-hook-for-agent-code-runners)
5. [4. Standalone Zero-Python Packaging and Multi-Language Integration](#4-standalone-zero-python-packaging-and-multi-language-integration)
6. [5. Integration Best Practices and Boundaries](#5-integration-best-practices-and-boundaries)

---

## Quick Integration Selector

| Surface | Ideal For | Connection / Import | End-User PC Needs Python? |
| :--- | :--- | :--- | :---: |
| **1. MCP Server (`--mcp`)** | Claude Desktop, Cursor, VS Code, Windsurf, Antigravity | Stdio JSON-RPC 2.0 | Yes (or via `wwrap.exe`) |
| **2. Python Library** | Python apps, graders, plugin evaluators, test harnesses | `from win_wrap import ...` | Yes |
| **3. `run_python_core` Hook** | Existing Linux-style agent code orchestrators | 3-line Windows guard + `resource` guard | Yes |
| **4. Standalone `wwrap.exe`** | C#, .NET, Rust, Go, C++, Node.js, and Electron apps | Subprocess call to `wwrap.exe` | **No — zero Python needed** |

---

## 1. Built-in Zero-Dependency MCP Server

You do not need external `mcp` packages or wrapper servers. Run the built-in pure-stdlib stdio server directly (supporting protocol versions `2025-06-18`, `2025-03-26`, and `2024-11-05`):

```powershell
# Globally installed via pip install .
wwrap --mcp --ro-bind C:\workspace\readonly --bind C:\workspace\scratch --cwd C:\workspace\scratch --mem 512 --timeout 30 --max-procs 2

# Portable mode without pip install
set PYTHONPATH=C:\path\to\win-wrap\lib
python -m win_wrap --mcp --bind C:\workspace\scratch --mem 512 --timeout 30 --max-procs 2

# Standalone zero-Python binary (add --python C:\path\to\python.exe to also enable run_sandboxed_python)
C:\path\to\wwrap.exe --mcp --isolate-session --ro-bind C:\workspace\readonly --bind C:\workspace\scratch --cwd C:\workspace\scratch --mem 512 --timeout 30 --max-procs 2
```

### Quick Manual Smoke Test (`PowerShell`)

Confirm the stdio JSON-RPC server replies cleanly before configuring an AI client:

```powershell
'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | wwrap --mcp
```

Expected output carries `"serverInfo": {"name": "win-wrap", "version": "0.1.2"}` and `"capabilities": {"tools": {"listChanged": false}}`. Captured tool streams (`stdout`/`stderr`) are safely bounded at `100,000` characters per stream. Note: when `2025-06-18` (or newer) is negotiated, JSON-RPC batch arrays are rejected with `-32600` per the MCP specification.

### Tools Exposed Over JSON-RPC 2.0 (`tools/list` / `tools/call`)

| Tool Name | Required Argument | Optional Arguments & Clamps |
| :--- | :--- | :--- |
| **`run_sandboxed_python`** | `code` (`string`) | `timeout` (`1..120`, default `30`), `memory_limit_mb` (`64..4096`, default `512`), `max_processes` (`1..64`, default `2`), `read_dirs`, `write_dirs`, `cwd`, `isolate_session` |
| **`run_sandboxed_process`** | `command` (`string[]` or non-empty string) | Same optional resource, directory, and session isolation parameters |
| **`get_sandbox_policy`** | *(none — read-only)* | Returns live operator policy JSON (`version`, `python_available`, `ro_roots`, `rw_roots`, `cwd`, `isolate_session`, `defaults`, `ceilings`; never exposes `env`) |

> [!IMPORTANT]
> **Operator Security Policy**:
> - **Hard Ceilings**: Operator flags `--mem`, `--timeout`, and `--max-procs` enforce strict upper caps (`--timeout` also overrides the default when omitted by the AI client).
> - **Default-Deny Directories & Strict `command[0]` (`longest-prefix`) / `pyvenv.cfg` Boundary**: Without `--ro-bind` or `--bind`, every agent-supplied `read_dirs`, `write_dirs`, or `cwd` is rejected cleanly before process launch (scratch-only isolated calls still succeed); `..` traversal, `\??\` / `\\.\` / `\\?\Volume` prefixes, drive-relative `C:foo`, NTFS ADS (`:stream`), nonexistent explicit `cwd` (`rc=125`), and read-only dirs passed as write targets are blocked. In `run_sandboxed_process`, `command[0]` must be a valid Windows PE (`MZ`) executable located inside trusted Windows system directories (`System32`, `SysWOW64`, direct `SystemRoot`), explicit operator `--ro-bind` roots, or trusted Python roots, evaluated with **longest-prefix wins and fail-closed tie-breaking** (`max_writable_depth >= max_ro_depth` -> rejected) so binaries dropped in a nested writable scratch folder (e.g., `.sandbox_scratch` inside a `--ro-bind` workspace) are blocked, and forged `pyvenv.cfg` `home` targets are rejected before any ACL grant.
> - **Frozen `wwrap.exe --mcp` & `--python`**: When running as a standalone frozen `wwrap.exe`, `run_sandboxed_python` is automatically hidden from `tools/list` (`"python_available": false` in `get_sandbox_policy`) and fails closed (`exit_code: 125`, `sandbox_error: true`) if invoked directly—unless the operator passes an explicit non-reparse `--python <path>` (such as an adjacent Embeddable Python `python.exe`).
> - **Per-Call Isolation (`--isolate-session`) & Shared-Mode Startup Warning**: In default `v0.1.x` shared `--mcp` mode (`isolate_session=false`), the server emits a one-time warning on `stderr` at startup (never `stdout`) because inherited `(OI)(CI)(RX)` NTFS ACEs granted to the shared `win_sandbox.v1` SID remain cached until `--cleanup` and stay visible to later calls. Pass `--isolate-session` for strict per-call SID/ACL revocation (`--isolate-session` becomes the default for `--mcp` in `v0.2.0`).
> - **Result Contract**: Execution tools return JSON `{"exit_code": int, "timed_out": bool, "sandbox_error": bool, "duration_ms": float, "stdout": str, "stderr": str}` and set `"isError": true` on any non-zero exit (`timed_out: true` when `exit_code == 124`; `sandbox_error: true` when `exit_code` is `124`, `125`, or `126`, distinguishing sandbox failures from normal non-zero app exits).

---

### Ready-to-Use AI Client Configurations

*(If you did not run `pip install .`, replace `"command": "wwrap"` with `"command": "python"`, prepend `"-m", "win_wrap"` to `"args"`, and add `"env": {"PYTHONPATH": "C:\\path\\to\\win-wrap\\lib"}`.)*

#### A. Claude Desktop (`%APPDATA%\Claude\claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "win-wrap": {
      "command": "wwrap",
      "args": [
        "--mcp",
        "--ro-bind", "C:\\work\\inputs",
        "--bind", "C:\\work\\scratch",
        "--cwd", "C:\\work\\scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ]
    }
  }
}
```

#### B. Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "win-wrap": {
      "command": "wwrap",
      "args": [
        "--mcp",
        "--ro-bind", "${workspaceFolder}",
        "--bind", "${workspaceFolder}\\.sandbox_scratch",
        "--cwd", "${workspaceFolder}\\.sandbox_scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ]
    }
  }
}
```

#### C. VS Code (`.vscode/mcp.json` + `.vscode/tasks.json`)

MCP Server configuration (`.vscode/mcp.json`):

```json
{
  "servers": {
    "win-wrap": {
      "type": "stdio",
      "command": "wwrap",
      "args": [
        "--mcp",
        "--ro-bind", "${workspaceFolder}",
        "--bind", "${workspaceFolder}\\.sandbox_scratch",
        "--cwd", "${workspaceFolder}\\.sandbox_scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ]
    }
  }
}
```

Isolated editor task (`.vscode/tasks.json`):

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "Run Script in Win-wrap",
      "type": "shell",
      "command": "wwrap",
      "args": [
        "--ro-bind", "${workspaceFolder}",
        "--bind", "${workspaceFolder}\\.sandbox_scratch",
        "--cwd", "${workspaceFolder}\\.sandbox_scratch",
        "--mem", "512",
        "--timeout", "30",
        "--",
        "python", "${file}"
      ],
      "problemMatcher": []
    }
  ]
}
```

#### D. Windsurf (`%USERPROFILE%\.codeium\windsurf\mcp_config.json`)

```json
{
  "mcpServers": {
    "win-wrap": {
      "command": "wwrap",
      "args": [
        "--mcp",
        "--ro-bind", "C:\\work\\inputs",
        "--bind", "C:\\work\\scratch",
        "--cwd", "C:\\work\\scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ]
    }
  }
}
```

#### E. Antigravity (`mcp_config.json`)

```json
{
  "mcpServers": {
    "win-wrap": {
      "command": "python",
      "args": [
        "-m", "win_wrap",
        "--mcp",
        "--ro-bind", "C:\\work\\inputs",
        "--bind", "C:\\work\\scratch",
        "--cwd", "C:\\work\\scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ],
      "env": {
        "PYTHONPATH": "C:\\path\\to\\win-wrap\\lib"
      }
    }
  }
}
```

#### F. Zero-Python Standalone `wwrap.exe` MCP Entry (Any AI Client)

After freezing `wwrap.exe` (see Section 4), register it directly so the AI client never depends on system Python or `PYTHONPATH`:

```json
{
  "mcpServers": {
    "win-wrap": {
      "command": "C:\\tools\\win-wrap\\wwrap.exe",
      "args": [
        "--mcp",
        "--ro-bind", "C:\\work\\inputs",
        "--bind", "C:\\work\\scratch",
        "--cwd", "C:\\work\\scratch",
        "--mem", "512",
        "--timeout", "30",
        "--max-procs", "2"
      ]
    }
  }
}
```

---

## 2. Python Library Integration

Install via `pip install .` (or place `lib/` on `PYTHONPATH`) and call either `run_python_windows` or `run_process_windows`:

### Executing Untrusted Python Code

```python
from win_wrap import run_python_windows, EXIT_SANDBOX, EXIT_TIMEOUT, EXIT_UNSUPPORTED

# Never raises exceptions: setup/policy failures return EXIT_SANDBOX (125) or EXIT_UNSUPPORTED (126)
stdout, stderr, returncode = run_python_windows(
    "print(2 + 2)",
    timeout=15,
    memory_limit_mb=512,
    max_processes=2,
    read_dirs=[],
    write_dirs=[],
)
if returncode == EXIT_TIMEOUT:
    print("Timed out:", stderr)
elif returncode in (EXIT_SANDBOX, EXIT_UNSUPPORTED):
    print("Sandbox setup refused:", stderr)
```

### Executing Any Native Windows Binary or Script

```python
from win_wrap import run_process_windows

stdout, stderr, returncode = run_process_windows(
    ["cmd.exe", "/c", "echo isolated"],
    cwd=r"C:\path\to\workspace",
    timeout=10,
    memory_limit_mb=256,
    max_processes=1,
    read_dirs=[r"C:\path\to\readonly_inputs"],
    write_dirs=[r"C:\path\to\scratch_output"],
    env={"MODE": "sandboxed"},
    isolate_session=False,
)
```

- When `returncode == 124` (`EXIT_TIMEOUT`), the sandboxed Job Object terminated the process tree on timeout.
- When `isolate_session=True`, an ephemeral one-shot AppContainer profile SID is created for the run and deleted immediately afterward.

---

## 3. Drop-in Hook for Agent Code Runners

If your application already implements `run_python(self, code, timeout=40)` on Linux/macOS and wants native Windows confinement:

### Step A: Route Windows Calls to `run_python_core`

```python
if os.name == "nt":
    from win_wrap import run_python_core
    return run_python_core(self, code, timeout=timeout)
```

`run_python_core(core, code, timeout=40, memory_limit_mb=1024)` reads `core.VENV`, applies `path_map` for `/agent/*` directories, grants scoped ACLs, clamps against `core.TIMEOUT_MAX`, and formats output via `core._snapshot()` and `core._clip()`.

### Step B: Guard Unix-Only `resource` Imports

```python
import os

if os.name != "nt":
    import resource
else:
    resource = None
```

*(Note: `win_sandbox` contains no top-level `resource` import and runs natively on Windows.)*

---

## 4. Standalone Zero-Python Packaging and Multi-Language Integration

Because [lib/win_sandbox.py](lib/win_sandbox.py) relies **only on Python's standard library and Windows Win32 APIs (`ctypes`)**, you can freeze it once on a developer PC into one self-contained `wwrap.exe` binary and embed it inside **C#, .NET, Rust, Go, C++, Node.js, or Electron** apps with **no Python installation required on end-user Windows PCs**.

### Step A: Build Standalone `wwrap.exe` (Developer Machine Only)

```powershell
# Recommended for fast startup: PyInstaller --onedir (outputs dist\wwrap\wwrap.exe)
py -m pip install pyinstaller
pyinstaller --onedir --clean --name wwrap --console lib/win_sandbox.py

# Alternative: Nuitka native standalone bundle
# py -m nuitka --standalone --output-filename=wwrap.exe lib/win_sandbox.py
```

Outputs `dist\wwrap\wwrap.exe` (ship the `dist\wwrap\` directory with your app; see [WIN_SANDBOX.md §8](WIN_SANDBOX.md#8-post-optimization-empirical-results-windows-11-and-windows-10) for bundle size and warm latency benchmarks), supporting every CLI and `--mcp` option identically to `wwrap` (pass `--python <path>` to `wwrap.exe --mcp` when you also want `run_sandboxed_python` enabled). Prebuilt ZIP releases include `SHA256SUMS.txt` and GitHub build provenance attestations.

> [!TIP]
> **Startup Speed (`--onedir` vs `--onefile`) & Persistent Host**:
> - Prefer **`--onedir`** (or **Nuitka `--standalone`**) over PyInstaller `--onefile`: `--onefile` unpacks the bundled Python runtime into `%TEMP%` on every launch, adding noticeable startup overhead (only use `--onefile` if a single file matters more than startup latency).
> - For high-frequency repeated calls from Node.js/C#/Rust/Go/C++, keep one long-lived **`wwrap.exe --mcp`** stdio process alive instead of spawning a fresh CLI process for every command.
> - To confine **native console executables** (`ffmpeg.exe`, `curl.exe`, CLI compilers, native console workers), bundle **only the `dist\wwrap\` folder** — zero Python installation needed on end-user machines. *(Note: **Node.js works reliably as an external host** invoking `wwrap` / `--mcp` over stdio, whereas `node.exe` as a guest links `USER32.dll`/`SHELL32.dll` and exits `0xC0000142` under zero-capability AppContainer.)*
> - To also confine **untrusted `.py` scripts** on Python-less machines, unzip Microsoft's **Windows Embeddable Python** (`python-3.13.x-embed-amd64.zip`) next to `wwrap.exe` (e.g. `YourApp\tools\py-embed\python.exe`) and pass `--ro-bind YourApp\tools\py-embed`.

---

### Step B: Invoke `wwrap.exe` from Any Language

#### 1. Node.js / TypeScript

```ts
import { spawnSync } from "node:child_process";

const res = spawnSync(
  "C:\\app\\tools\\wwrap.exe", // Or "wwrap" if installed on PATH
  [
    "--ro-bind", "C:\\data\\input",
    "--bind", "C:\\data\\output",
    "--cwd", "C:\\data\\output",
    "--mem", "512",
    "--timeout", "20",
    "--max-procs", "2",
    "--env", "PYTHONIOENCODING=utf-8",
    "--",
    "C:\\app\\tools\\worker.exe", "C:\\data\\input\\job.json"
  ],
  { encoding: "utf-8" }
);

// Exit codes: 0..N = child exit code, 101 = venv w/ max-procs 1, 124 = timeout, 125 = sandbox error, 126 = unsupported OS
```

#### 2. C# / .NET

```csharp
using System;
using System.Diagnostics;

var psi = new ProcessStartInfo
{
    FileName = @"C:\app\tools\wwrap.exe",
    UseShellExecute = false,
    RedirectStandardOutput = true,
    RedirectStandardError = true,
    CreateNoWindow = true,
};
foreach (var arg in new[] {
    "--ro-bind", @"C:\data\input",
    "--bind", @"C:\data\output",
    "--cwd", @"C:\data\output",
    "--mem", "512",
    "--timeout", "20",
    "--max-procs", "2",
    "--",
    @"C:\app\tools\worker.exe", @"C:\data\input\job.json"
})
{
    psi.ArgumentList.Add(arg);
}

using var proc = Process.Start(psi)!;
var outTask = proc.StandardOutput.ReadToEndAsync(); // Read concurrently to prevent pipe buffer deadlocks
string stderr = proc.StandardError.ReadToEnd();
string stdout = outTask.GetAwaiter().GetResult();
proc.WaitForExit();
// Check proc.ExitCode: 124 = timeout, 125 = fail-closed sandbox error, 126 = unsupported OS
```

#### 3. Go

```go
package main

import (
	"bytes"
	"fmt"
	"os/exec"
)

func main() {
	cmd := exec.Command(
		`C:\app\tools\wwrap.exe`,
		"--ro-bind", `C:\data\input`,
		"--bind", `C:\data\output`,
		"--cwd", `C:\data\output`,
		"--mem", "512",
		"--timeout", "20",
		"--max-procs", "2",
		"--",
		`C:\app\tools\worker.exe`, `C:\data\input\job.json`,
	)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	fmt.Println("exit err:", err, "stdout:", out.String(), "stderr:", errBuf.String())
}
```

#### 4. Rust

```rust
use std::process::Command;

fn main() {
    let output = Command::new(r"C:\app\tools\wwrap.exe")
        .args([
            "--ro-bind", r"C:\data\input",
            "--bind", r"C:\data\output",
            "--cwd", r"C:\data\output",
            "--mem", "512",
            "--timeout", "20",
            "--max-procs", "2",
            "--",
            r"C:\app\tools\worker.exe",
            r"C:\data\input\job.json",
        ])
        .output()
        .expect("failed to start wwrap.exe");

    println!("code={:?}", output.status.code()); // 124=timeout, 125=sandbox failure, 126=unsupported OS
}
```

#### 5. C++ (Win32 `CreateProcessW`)

```cpp
#include <windows.h>
#include <iostream>
#include <string>

int wmain() {
    std::wstring cmd =
        L"\"C:\\app\\tools\\wwrap.exe\" "
        L"--ro-bind \"C:\\data\\input\" "
        L"--bind \"C:\\data\\output\" "
        L"--cwd \"C:\\data\\output\" "
        L"--mem 512 --timeout 20 --max-procs 2 -- "
        L"\"C:\\app\\tools\\worker.exe\" \"C:\\data\\input\\job.json\"";

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        std::wcerr << L"CreateProcessW failed: " << GetLastError() << L"\n";
        return 1;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode); // 124=timeout, 125=sandbox failure, 126=unsupported OS
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    std::wcout << L"exit_code=" << exitCode << L"\n";
    return static_cast<int>(exitCode);
}
```

---

## 5. Integration Best Practices and Boundaries

- **Explicit Path Exposure**: Keep `--ro-bind` / `read_dirs` and `--bind` / `write_dirs` as narrow as possible. Never bind `%USERPROFILE%` or `C:\Windows\System32`.
- **Virtual Environments (`venv`) Process Ceiling**: Windows `venv\Scripts\python.exe` launches the base interpreter as a child process, so always configure `--max-procs 2` or higher (`max_processes=1` returns `rc=101`).
- **Orphaned Cleanup & State Location**: Call `win_wrap.cleanup_sandbox()` (or `wwrap --cleanup` / `wwrap.exe --cleanup`) on startup or shutdown to sweep `.winsbx_*` records under `%LOCALAPPDATA%\win_wrap` (`%TEMP%` fallback; `py_mirror\` stays cached across runs).
- **Kernel Boundaries**: Provides OS-level AppContainer (`CapabilityCount = 0`), Job Objects (`UI_RESTRICT_ALL = 0xFF`, `WaitForSingleObject` + `TerminateJobObject`), and scoped NTFS DACLs (`0x001200A9` `RX` / `0x001301FF` `RXW`). Standard system directories readable by `ALL APPLICATION PACKAGES` remain readable. See [WIN_SANDBOX.md](WIN_SANDBOX.md) and [SECURITY.md](SECURITY.md).
