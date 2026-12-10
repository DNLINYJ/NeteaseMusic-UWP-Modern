"""Run the same disposable-database exporter for explicitly listed addresses."""

import runpy
import sys
from pathlib import Path

if len(sys.argv) < 2:
    raise SystemExit("Supply at least one hexadecimal address.")
runpy.run_path(str(Path(__file__).with_name("trace_comments.py")), run_name="__main__")
