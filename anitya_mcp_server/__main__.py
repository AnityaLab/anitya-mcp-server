"""Module entrypoint for `python3 -m anitya_mcp_server`."""

from __future__ import annotations

import sys

from anitya_mcp_server.server import main

if __name__ == "__main__":
    sys.exit(main())
