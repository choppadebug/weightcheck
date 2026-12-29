"""Portable entry point. Start with a trusted python -I -S -B."""

import sys
from pathlib import Path

if __name__ == "__main__":
    if not (sys.flags.isolated and sys.flags.no_site):
        sys.exit('Use a trusted python -I -S -B "/path/to/weightcheck.py" COMMAND')
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from weightcheck_core.cli import main

    sys.exit(main())
