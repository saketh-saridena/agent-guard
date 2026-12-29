"""Allow running `python3 -m agent_guard`."""
import sys

from agent_guard.cli import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
