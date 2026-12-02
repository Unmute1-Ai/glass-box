"""Generate golden fixtures for the console's client-side chain verifier.

Runs real harness scenarios and dumps the receipt chains exactly as the
wrapper serializes them (server.run.receipt_to_dict), so the JS verifier is
tested against the Python harness's own digests, not a hand-copied sample.

Usage: python3 _gen_fixtures.py > test/fixtures/golden.json   (from console/harness)
"""
import json
import sys

sys.path.insert(0, ".")
sys.path.insert(0, "../harness")

from server.run import receipt_to_dict  # noqa: E402
from server.scenarios import run_scenario  # noqa: E402

out = {}
for sid in ("S1", "S2", "S7"):
    outcome = run_scenario(sid)
    out[sid] = [receipt_to_dict(r) for r in outcome.receipts]

json.dump(out, sys.stdout, indent=2, sort_keys=True)
