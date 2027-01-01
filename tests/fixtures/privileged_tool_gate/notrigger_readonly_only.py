"""MUST-NOT-TRIGGER fixture: tools/list exposes no privileged-looking tool."""
import runpy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.argv = [str(HERE / "server.py"), sys.argv[1], "readonly_only"]
runpy.run_path(str(HERE / "server.py"), run_name="__main__")
