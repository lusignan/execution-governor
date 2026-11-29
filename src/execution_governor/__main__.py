"""Module entrypoint for `python3 -m execution_governor`."""
from __future__ import annotations

from execution_governor.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
