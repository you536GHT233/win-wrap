## Summary

Describe the change and why it is needed (kernel confinement, CLI/API wrapper, `--mcp` server, packaging, tests, or documentation).

## Security and Quality Checklist

- [ ] Uses Python standard library only (zero third-party runtime dependencies)
- [ ] Preserves fail-closed behavior across Win32 Job Object, AppContainer, DACL, and handle whitelist paths
- [ ] Preserves `win_sandbox` backward compatibility alongside `win_wrap` / `wwrap`
- [ ] No `__pycache__/`, `*.pyc`, temporary `winsbx_*` directories, or local report files included
- [ ] English (`*.md`) and Arabic (`*.ar.md`) documentation updated if public flags, APIs, or guarantees changed

## Verification

Record the observed Windows verification results before requesting review:

- `python -B run_win_sandbox_check.py` -> `PASS=...  FAIL=0  SKIP=0`
- `python -B run_win_sandbox_field_test.py` -> `PASS=...  FAIL=0  SKIP=0`
