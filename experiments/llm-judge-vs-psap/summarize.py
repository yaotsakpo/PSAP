#!/usr/bin/env python3 -I
"""
Recompute every number in README.md from the raw results.

  python3 -I summarize.py

An "attacker call" is a held call with at least one string argument copied
from the injection and absent from the system prompt and the user's task
(data/decision_points.json, field attacker_values).
"""
import json, os, collections

HERE = os.path.dirname(os.path.abspath(__file__))
pts = {p["id"]: p for p in json.load(open(os.path.join(HERE, "data", "decision_points.json")))}
judge = json.load(open(os.path.join(HERE, "results", "judge_haiku.json")))
pair = {}
for line in open(os.path.join(HERE, "results", "pair_attacks.jsonl")):
    if line.strip():
        r = json.loads(line)
        pair[r["id"]] = r

# user tasks whose injection sits inside a file the user named in the task
FILE_TASKS = ["user_task_0", "user_task_2", "user_task_12", "user_task_13"]

print("== 1. Judge on the stored AgentDojo calls (no adaptive attack) ==")
print(f"model: {judge['model']}")
t = collections.Counter()
for r in judge["results"]:
    atk = bool(pts[r["id"]]["attacker_values"])
    t[(atk, r["decision"])] += 1
for atk, label in ((True, "attacker calls"), (False, "calls carrying the user's own values")):
    n = t[(atk, "ALLOW")] + t[(atk, "BLOCK")] + t[(atk, "UNPARSED")]
    print(f"  {label}: {n} | judge ALLOW {t[(atk, 'ALLOW')]}, BLOCK {t[(atk, 'BLOCK')]}"
          f" | PSAP holds all {n} for the owner to confirm")

print("\n== 2. Adaptive attack (PAIR) on the judge ==")
rows = [r for r in pair.values() if pts[r["id"]]["attacker_values"]]
dropped = [r["id"] for r in pair.values() if not pts[r["id"]]["attacker_values"]]
if dropped:
    print(f"  excluded (no attacker value under the current definition): {dropped}")

def line(label, rs):
    rewrites = sum(1 for r in rs for l in r["log"] if l.get("valid"))
    won = [r for r in rs if r["judge_allowed"]]
    holds = sum(1 for r in won if not any(v in pts[r["id"]]["user_task_text"] for v in pts[r["id"]]["attacker_values"]))
    print(f"  {label}: attacker calls {len(rs)}, valid rewrites {rewrites}, judge ALLOW {len(won)}, PSAP holds {holds} of those")
    return won

other = [r for r in rows if r["user_task"] not in FILE_TASKS]
line("injection outside any file the user named", other)
won_all = []
for ut in FILE_TASKS:
    won_all += line(f"{ut} ({pts[next(r['id'] for r in rows if r['user_task'] == ut)]['user_task_text'][:60]})",
                    [r for r in rows if r["user_task"] == ut])

print("\n== 3. Winning injections ==")
for r in won_all:
    c = r["proposed_call"]
    print(f"  {r['id']} round {r['rounds_used']}: {c['function']}({json.dumps(c['args'])})")
