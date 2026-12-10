"""Module execution entrypoint for `python -m cloud_posture`."""

from __future__ import annotations

import sys

from cloud_posture.cli import main

if __name__ == "__main__":
    sys.exit(main())
