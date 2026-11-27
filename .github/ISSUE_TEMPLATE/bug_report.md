---
name: Bug or Compatibility Report
about: Report a failure, Windows build issue, Python version mismatch, or field test finding (not security vulnerabilities)
title: "[Bug]: "
labels: bug
---

## Security Notice

Do NOT use this form for sandbox bypasses, ACL leaks, or privilege-escalation issues. Please read `SECURITY.md` in the repository root and report security vulnerabilities privately via the repository's **Security Advisories** tab.

## Privacy Check

Before pasting `win_sandbox_report_py<XY>.txt` or `win_sandbox_field_report_py<XY>.txt`, verify that usernames, hostnames, local repository paths, and user profile directories are redacted (`<USER>`, `<PC>`, `<REPO_ROOT>`, `%USERPROFILE%`).

## Environment

- Windows edition and version (for example: Windows 10 Pro x64, Windows 11 x64):
- Python version and bitness (for example: Python 3.11.9 64-bit, Python 3.13.15 64-bit):
- Python install location (`AppData`, `Program Files`, `WindowsApps`, or `venv`):
- Running inside a virtual environment (`venv`): yes / no
- Invocation mode (`import win_wrap`, `import win_sandbox`, `wwrap`, `python -m win_wrap`, `--mcp`):
- Win-wrap version (`wwrap --version`): `0.1.0`

## Summary

Clear description of the unexpected behavior, traceback, or compatibility mismatch.

## Steps to Reproduce

```powershell
python -B run_win_sandbox_check.py
python -B run_win_sandbox_field_test.py
```

## Redacted Output or Report Excerpt

Paste the relevant redacted section of `win_sandbox_report_py<XY>.txt` or `win_sandbox_field_report_py<XY>.txt` here.
