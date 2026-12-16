"""`python -m brillq_probe` runs the same command line tool as `brillq-probe`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
