[English](CONTRIBUTING.md) | [Arabic version](CONTRIBUTING.ar.md) · [Home](README.md) · [Beginner & API Manual](USAGE.md) · [Security Policy](SECURITY.md)

# Contributing to `Win-wrap`

### Contribution standards, fail-closed security review rules, and local Windows verification workflow.

Thank you for helping improve **`Win-wrap`** (`wwrap` / `win_sandbox`). Because this project enforces OS-level containment boundaries, changes are reviewed for fail-closed kernel safety, minimal privilege exposure, and Windows compatibility.

---

## Ground Rules

1. **Zero External Runtime Dependencies**: `lib/win_wrap` and [lib/win_sandbox.py](lib/win_sandbox.py) must use only Python's standard library (`>= 3.10`) and direct Win32 `ctypes` calls (no `pywin32`, third-party packages, or `shell=True`).
2. **Fail Closed Always**: If an ACL grant, Job Object limit, handle attribute list, pipe setup, or AppContainer token creation fails, abort before `ResumeThread`.
3. **Preserve `win_sandbox` Compatibility**: Keep public symbols, constants, exit codes (`124`, `125`, `126`), `win_sandbox` imports, and `win-sandbox` / `python -m win_sandbox` intact alongside `win_wrap` / `wwrap`.
4. **No Sensitive Data or Bytecode Cache**: Never commit personal paths, usernames, computer names, generated reports (`win_sandbox_report*.txt`, `win_sandbox_field_report*.txt`), or `__pycache__/` / `*.pyc` files.
5. **Private Security Reporting**: Do not file public issues exposing live sandbox escapes; follow [SECURITY.md](SECURITY.md).

---

## Local Development & Verification

Run both verification suites from a standard (non-sandboxed) Windows terminal without writing bytecode cache:

```powershell
python -B run_win_sandbox_check.py
python -B run_win_sandbox_field_test.py
```

- [tests/test_win_sandbox.py](tests/test_win_sandbox.py) (executed directly or via the diagnostic runner [run_win_sandbox_check.py](run_win_sandbox_check.py)): expected **`PASS=202  FAIL=0  SKIP=0`**.
- [run_win_sandbox_field_test.py](run_win_sandbox_field_test.py): expected **`PASS=17  FAIL=0  SKIP=0`**.
- Verify `venv` edge cases cleanly (`max_processes >= 2` is required because `venvlauncher.exe` spawns the base Python executable).

---

## Documentation & Pull Request Process

- Keep English (`*.md`) and Arabic (`*.ar.md`) docs aligned on CLI flags, API parameters, `--mcp` schemas, and empirically observed platforms.
- Fork the repository, work on a focused branch, add unit/mocked/live tests for behavior changes, and include your post-edit test counts plus OS and Python versions in the PR checklist.
