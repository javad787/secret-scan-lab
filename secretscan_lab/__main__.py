"""Entry point: ``python -m secretscan_lab``."""

import sys

from .scanner import main

if __name__ == "__main__":
    sys.exit(main())
