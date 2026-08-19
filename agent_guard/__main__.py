"""Direct execution entrypoint for python -m agent_guard."""

import sys
from agent_guard.cli import main

if __name__ == "__main__":
    sys.exit(main())
