"""Win-wrap: native zero-dependency Windows process sandbox inspired by Linux bubblewrap (bwrap)."""
import os
import sys

try:
    import win_sandbox as _win_sandbox  # noqa: F401
except ImportError:
    _LIB_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _LIB_DIR not in sys.path:
        sys.path.insert(0, _LIB_DIR)

from win_sandbox import (  # noqa: E402
    CPU_GRACE_SECONDS,
    DEFAULT_MAX_PROCESSES,
    DEFAULT_MEMORY_MB,
    DEFAULT_TIMEOUT,
    EXIT_SANDBOX,
    EXIT_TIMEOUT,
    EXIT_UNSUPPORTED,
    GRANTED_RECORDS_FILE,
    HARD_MAX_MEMORY_MB,
    HARD_MAX_PROCESSES,
    HARD_MAX_TIMEOUT,
    MAX_CAPTURE_BYTES,
    MIN_MAX_PROCESSES,
    MIN_MEMORY_MB,
    PROFILE_NAME,
    SESSIONS_RECORDS_FILE,
    STATE_DIR,
    SandboxError,
    __version__,
    cleanup_sandbox,
    cli_main,
    describe_limits,
    is_supported,
    probe,
    run_process_windows,
    run_python_core,
    run_python_windows,
)

__all__ = [
    "__version__",
    "run_process_windows",
    "run_python_windows",
    "run_python_core",
    "cleanup_sandbox",
    "probe",
    "is_supported",
    "describe_limits",
    "cli_main",
    "SandboxError",
    "EXIT_TIMEOUT",
    "EXIT_SANDBOX",
    "EXIT_UNSUPPORTED",
    "PROFILE_NAME",
    "DEFAULT_TIMEOUT",
    "HARD_MAX_TIMEOUT",
    "DEFAULT_MEMORY_MB",
    "MIN_MEMORY_MB",
    "HARD_MAX_MEMORY_MB",
    "DEFAULT_MAX_PROCESSES",
    "MIN_MAX_PROCESSES",
    "HARD_MAX_PROCESSES",
    "CPU_GRACE_SECONDS",
    "MAX_CAPTURE_BYTES",
    "STATE_DIR",
    "GRANTED_RECORDS_FILE",
    "SESSIONS_RECORDS_FILE",
]
