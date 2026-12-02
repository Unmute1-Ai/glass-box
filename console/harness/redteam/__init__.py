"""U1 harness red-team suite (read-only attacker: u1_harness/ is never modified).

Run from the harness root:
    python3 -m unittest discover -s redteam -v

Every probe prints ATTACK SUCCESS (finding reproduced) or ATTACK BLOCKED
(design held) with the concrete evidence inline. A summary table prints at the
end of the run.
"""
