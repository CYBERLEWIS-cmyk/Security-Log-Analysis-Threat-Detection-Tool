"""Convenience runner for LogSentinel.

This script lets you run LogSentinel without installing the package. It adds the
`src/` directory to `sys.path` and then delegates to the normal CLI entrypoint.

Usage:
  python run_logsentinel.py --file sample_logs/auth.log --out reports
"""

from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parent
    src_dir = root / "src"
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))

    from logsentinel.cli import main as cli_main

    return cli_main(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
