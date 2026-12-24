"""Module entrypoint for `python -m agent_platform`."""

from __future__ import annotations

import sys

from agent_platform.cli import main

if __name__ == "__main__":
    sys.exit(main())
