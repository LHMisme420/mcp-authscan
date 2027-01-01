"""MUST-NOT-TRIGGER fixture: privileged tools/call requires a second scope."""
import runpy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.argv = [str(HERE / "server.py"), sys.argv[1], "step_up_scope"]
runpy.run_path(str(HERE / "server.py"), run_name="__main__")
