"""MUST-TRIGGER fixture: a valid bearer token may call privileged tools."""
import runpy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.argv = [str(HERE / "server.py"), sys.argv[1], "unconstrained"]
runpy.run_path(str(HERE / "server.py"), run_name="__main__")
