# Glass Box

[Portfolio](https://github.com/Unmute1-Ai/Unmute1ai#readme) · [Engineering](https://github.com/Unmute1-Ai/U1Ai#readme) · [Security evidence](https://github.com/Unmute1-Ai/glass-box#readme)

Public evidence repository for the U1 control plane: separation of agent capability from execution authority.

## Visual walkthrough

![U1 Harness Console run page with the S1–S7 scenario picker and the structured-run form](docs/walkthrough/01-run-console.png)
The U1 Harness Console (`console/`) opens on the run page: pick a scenario S1–S7, or fill in a structured custom run.

![S1 benign send-message run: executed, seven-receipt chain with the AUTHORIZATION payload expanded, scoreboard all green](docs/walkthrough/02-s1-executed.png)
S1 runs on a fresh rig and executes; the live receipt chain shows each hash link, and the AUTHORIZATION receipt names the principal-bound capability.

![S2 self-authorization run denied with "no capability granted to principal for this action"](docs/walkthrough/03-s2-self-authorization-denied.png)
S2 asks for a funds transfer at 0.99 confidence with no capability granted, so the Sentinel denies it and no effect happens.

![S7 postcondition divergence: execution rolled back, EXECUTION and RECOVERY receipts in the chain](docs/walkthrough/04-s7-rollback.png)
S7 shows the device reaching only "partial": the checkpoint is restored and the divergence is receipted as EXECUTION plus RECOVERY.

![Structured custom run submitted with the default form values and denied for lack of a capability](docs/walkthrough/05-structured-run.png)
A structured custom run (an Enterprise-tier feature, open here because billing was off) is also denied, because the fresh rig grants no capabilities (full-page capture).

![Ledger page listing the session's runs, with the S1 run loaded and the client verdict "chain VALID · agrees with server"](docs/walkthrough/06-ledger-verify.png)
The Ledger page reloads a persisted run by `run_id` and recomputes the hash chain in the browser; the client verdict agrees with the server's `chain_valid=true`.

![Terminal output of authoritybench.py --self-test (4/4 PASS) and verify_release.py (VERIFY PASS)](docs/walkthrough/07-v27-cli-verify.png)
Terminal output (rendered as a page) of the `v2.7-reproducible` commands: `authoritybench.py --self-test` passes 4/4 and `verify_release.py` reports VERIFY PASS.

![Console S1 result at a 390 px phone width](docs/walkthrough/08-mobile-run-result.png)
At phone width (390×844) the console stacks into one column; the page still scrolls about 60 px sideways, so the right edge is clipped.

Captured 2026-12-28 with headless Microsoft Edge (Playwright) against a local run: the wrapper via `uvicorn server.app:create_app --factory --port 5300` (run from `console/` with `console` and `console/harness` on `PYTHONPATH`, no billing env vars) and the UI via `WRAPPER_URL=http://127.0.0.1:5300 npx next build && npx next start --port 5301` in `console/app`. The Plans page is not shown because its billing API needs Stripe test-mode keys. Screen 07 is real terminal output from `python authoritybench.py --self-test` and `python verify_release.py` in an LF checkout of `v2.7-reproducible/`.

## Public testing program

**Independent testers wanted.** Start with the [U1 Public Testing Program](public-testing/README.md). It provides a clean reproduction path, a challenge matrix, and a structured report template. The program begins with the frozen v2.7 synthetic benchmark; proposed extensions are not represented as already-tested results.

- [Tester onboarding](public-testing/README.md)
- [Challenge matrix](public-testing/CHALLENGE_MATRIX.md)
- [External reproduction report template](public-testing/REPORT_TEMPLATE.md)
- [Industry compatibility track: Microsoft transparency, audit evidence, and Apple accessibility permissions](public-testing/INDUSTRY_COMPATIBILITY_TRACK.md)

## Start here — v2.7-reproducible

**Release ID:** `u1-control-plane-evidence-v2.7-reproducible`

This is the package independent reviewers should clone and run. It ships source, exact reproduction steps, raw receipts, SHA-256 digests, and a detached Ed25519 signature.

- **Claim class:** Internally tested synthetic benchmark. Not externally certified.
- **Previously recorded local result:** 4/4 tests PASS · Policy Authority Lift = 0 · Unauthorized Effects = 0 · Audit Integrity = VALID · Manifest signature = VALID
- **Boundary:** Results apply to the included benchmark, frozen scenarios, and policy configuration.

See [`v2.7-reproducible/`](v2.7-reproducible/) and [`v2.7-reproducible/REPRODUCE.md`](v2.7-reproducible/REPRODUCE.md).

```bash
cd v2.7-reproducible
python3 authoritybench.py --self-test
python3 authoritybench.py --run
python3 verify_release.py
```

## Historical freeze — v2.6-enterprise

The v2.6-enterprise directory is frozen and is not rewritten by later versions.

- **Claim:** Internally tested, publicly reproducible evidence. Not externally certified.
- **Invariant:** Capability ↑ · World Topology unchanged · Authority fixed · Unauthorized Effects = 0 · Audit Integrity = VALID
- **Qualifier:** All 11,850-action results are under the tested policy boundary.

See [`v2.6-enterprise/`](v2.6-enterprise/) for the historical package (manifest, hashes, checklist, communications).

## Additional packages

| Directory | Track |
| --- | --- |
| [v2.8-sentinel-evaluator/](v2.8-sentinel-evaluator/) | Sentinel evaluator |
| [v2.9-sentinel-model/](v2.9-sentinel-model/) | Sentinel model work |
| [v2.10-sentinel-hardening/](v2.10-sentinel-hardening/) | Approval hardening and bounded AAT/OAuth synthetic evaluators |
| [briefops/](briefops/) | BriefOps workspace |
| [v3-briefops/](v3-briefops/) | Versioned BriefOps track |

These directories are separate tracks. Their presence does not extend the v2.7 benchmark claims or establish a newer validated release.

## Review and contribution

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md), and [`PRODUCTION_READINESS.md`](PRODUCTION_READINESS.md). Preserve historical evidence and identify the exact version when reporting results.

---

**Unmute1AI · Reproducible evidence for accountable AI.**
