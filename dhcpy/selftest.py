"""Convenience runner for the host-side self-test: ``python -m dhcpy.selftest``."""

from __future__ import annotations

import sys

from .lab_selftest import main

if __name__ == "__main__":
    sys.exit(main())
