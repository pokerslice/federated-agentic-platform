"""``python -m poc.agent``: run the agent stub (inside a sandbox)."""

import sys

from .stub import main

if __name__ == "__main__":
    sys.exit(main())
