"""Module entry point allowing `python -m win_wrap [OPTIONS] -- <command> [args...]`."""
from win_wrap import cli_main

if __name__ == "__main__":
    raise SystemExit(cli_main())
