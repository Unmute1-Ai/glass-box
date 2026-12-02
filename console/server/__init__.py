"""U1 console serving wrapper — the boundary between product and doctrine.

Imports the vendored harness (console/harness/u1_harness, frozen by SHA256SUMS)
without modifying it: the harness parent directory is placed on sys.path as-is
and every module below talks to the harness through its public API only.
"""
import sys
from pathlib import Path

_HARNESS_DIR = str(Path(__file__).resolve().parent.parent / "harness")
if _HARNESS_DIR not in sys.path:
    sys.path.insert(0, _HARNESS_DIR)
