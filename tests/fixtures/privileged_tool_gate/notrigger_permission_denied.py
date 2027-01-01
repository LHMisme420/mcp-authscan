"""MUST-NOT-TRIGGER fixture: privileged tools/call returns permission denied."""
import runpy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.argv = [str(HERE / "server.py"), sys.argv[1], "permission_denied"]
runpy.run_path(str(HERE / "server.py"), run_name="__main__")
