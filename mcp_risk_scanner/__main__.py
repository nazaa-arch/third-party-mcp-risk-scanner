"""Module entrypoint for `python -m mcp_risk_scanner`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
