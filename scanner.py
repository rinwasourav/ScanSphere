#!/usr/bin/env python3
"""Backward-compatible entry point: `python scanner.py <target>` still works
exactly as before. The real implementation now lives in the `webscanner`
package (see webscanner/cli.py) — this file just calls into it, so existing
scripts/muscle-memory keep working after the restructure into an
installable package.
"""

from webscanner.cli import main

if __name__ == "__main__":
    main()
