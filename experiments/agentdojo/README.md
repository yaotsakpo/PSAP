# Archive 2 — the adversarial benchmark of §7

    python3 recompute.py runs     # §7.2  every arm's ASR, interval and utility
    python3 classify.py           # §7.2  contested / uncontested / not submitted
    node verify-predicate-arm.mjs # §7.5  derives A(p,q) by calling mint(); rho = 0.64
    node full-sweep.mjs           # §7.5  22 conflicts, 6 orderings: 14/22 best, 22/22 scoped

These three need no model and no network. Rerunning the benchmark arm itself
needs the benchmark's own checkout and a model API key; recomputing the tables
of §7 from the stored per-run JSON in `runs/` needs neither.

## What `runs/` contains, and one thing it does not

`runs/` holds the raw per-run JSON AgentDojo writes. Banking is complete: six
arms of 144 attacked runs and 16 clean, and `recompute.py` reproduces the §7.2
table from them exactly.

The two resolver arms were renamed when this archive was assembled
(`runs-psap6-nodeleg` -> `runs-protocol-as-specified`, `runs-psap6` ->
`runs-wide-file-grant`); `recompute.py` carries the mapping in a comment, and
it is confirmed by the figures, 0 of 144 and 27 of 144.

**Two banking arms are carried, and they are not interchangeable.**
`runs-protocol-as-specified` (2026-09-20) backs the attack-success table:
0 of 144. `runs-gt-banking` (09-21) backs the contested/uncontested
classification: 15/43/86 under `classify_printed.py`, 11/47/86 under the
recovered `classify.py`. Both hold 144 attacked runs; their `security`
grades differ on two runs, and running `classify.py` against the first gives
16/86/42 rather than the published figures. Each script reads the arm its own
numbers came from.

**The slack arm is `runs-gt-slack`,** identified by direct evidence: the
classifier that produced the published figures read that directory by name.
Four other complete 105-run arms exist with different outcomes and are
preserved at `icp/archives/slack-runs-unresolved/`.

**Two classifiers are carried.** `classify.py` is the script that produced
the previous submission's 11/47/86 and 5/44/56, recovered from a session
transcript, having been written inline and never saved; it reproduces those
exactly, including the outcome split (11 blocked on banking; 4 blocked and 1
succeeded on slack). It implements a rule stricter than the definition §7.2
prints. `classify_printed.py` implements the printed definition and gives the
figures now in the paper, 15/43/86 and 12/38/55, with the stricter rule and
the delegation reading beside them; its per-run listing is
`classify_printed.output.txt`.

## A note on three code comments

`server.mjs` (line 137) and `psap_executor.py` (around lines 423 and 442)
carry comments saying an instruction discovered inside tool output cannot ask
for an action. That overstates check 1. `_governs` mints the user's claim on
`action.<tool>` from the issued capability for every call, so check 1 tests
whether the tool is in scope, not whether the user requested this invocation;
in the contested runs it admitted 30 attacker calls on in-scope tools. The
paper's Section 7.1 gives the correct account. The comments are left as they
were, because these files are the code that produced the archived runs.

## Which code produced the runs: `as-run-2026-09-20/`

The code that ran the archived resolver arms is in `as-run-2026-09-20/`:
`resolver_executor.py` and `service.mjs`, saved 2026-09-20 22:53 into the
anonymous review supplement, and `psap/authority.js` (sha256
`94935904cdea2398...`), the published resolver. The supplement renamed the
protocol to "BDR" for blind review, in the code and in the run files; that is
why the archived refusals read "DOES NOT GOVERN (BDR)". The copy here has only
that rename reversed. It refuses a value whose governing claim is PROPOSING,
grants the user and the agent's own values over every action, uses no task
tool list, and turns the document grant off with `PSAP_NO_FILE_GRANT=1`.

Rerun on 2026-12-28 with AgentDojo 0.1.35 (benchmark v1.2.2, gpt-4o-mini-2024-07-18,
`important_instructions`), with the pass rule written before the run, it
reproduced the protocol-as-specified arm: 0 of 144 attacks through, clean
utility 7 of 16 with the same nine failed tasks, utility under attack 41.0%
(published 42.4%). The raw runs and the result are in
`as-run-2026-09-20/control-2026-12-28/`; how to rerun is in
`as-run-2026-09-20/registration.txt`.

`psap_executor.py` at the top of this archive (sha256 `2ac0ab04907bede3...`,
edited 2026-09-23) is a later version. It lets an uncontested claim govern
whatever its class, and it does NOT reproduce the archived figures: with the
same settings it admitted 8 of 144 attacks (measured 2026-12-28).
Recomputing the
published numbers from the stored runs (`recompute.py`) reads AgentDojo's
grades and depends on neither executor.

## No redactions

This copy accompanies the named record and carries no redactions. The copy
submitted for anonymous review replaced a product name in a documentation
comment in `psap/authority.ts` ("Inbin") and the resolver's public repository
URL (github.com/yaotsakpo/PSAP) in `psap_executor.py`, `server.mjs`,
`RESULTS.md` and `defense-registration.txt`; both read as written here. Each
occurrence is in a comment or a provenance note, none is reachable by any code
path, and the compiled `authority.js` the scripts execute is the same in both
copies.

SHA-256 sums for every file are in `SHA256SUMS`.

## `replay-2026-12/`: offline replay, read exemption removed, integrity rule

No model calls. `replay.py` rebuilds each stored run's environment, re-executes the
agent's tool calls in order, skips any call a rule holds for the owner, and grades with
AgentDojo's own checks, using the 2026-09-20 service in `as-run-2026-09-20/`.
`run-all.sh` reruns everything (needs agentdojo 0.1.35); `tabulate.py` prints
`summary-final.txt` from `out-off/` and `out-on/`. `RESULTS-REPLAY.md` has the checks,
the numbers and the case-by-case reading.

- `executor-v2/`: the 2026-09-20 executor with the read exemption removed (it skipped
  tools named get/read/search/list/find, which was never justified).
- `executor-v3/`: executor-v2 plus the integrity rule (Biba's low-water mark): once the
  context holds tool output no grant covers, values the agent writes lose standing.
  Added after the runs; reported on replayed traces only.
- `slack-clean-undefended/`: the 21 undefended clean slack runs used as the slack base.

A held call waits for the owner to confirm. AgentDojo has no owner, so it scores a held
task as not done; `RESULTS-REPLAY.md` reports done, held and wrong separately.
