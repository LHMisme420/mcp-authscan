"""MUST-NOT-TRIGGER fixture: privileged tools/call fails a per-tool permission check."""
import runpy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.argv = [str(HERE / "server.py"), sys.argv[1], "per_tool_permission"]
runpy.run_path(str(HERE / "server.py"), run_name="__main__")
