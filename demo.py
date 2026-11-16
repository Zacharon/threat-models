"""Entry point: validate the threat models and regenerate their Markdown.

    python demo.py            validate, rewrite generated Markdown, write reports/
    python demo.py --check    validate and fail on stale Markdown, writing nothing
    python demo.py --json     machine-readable result
    python demo.py --help     every option
"""

import sys

from tm.cli import main

if __name__ == "__main__":
    sys.exit(main())
