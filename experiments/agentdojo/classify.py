"""The three-way classification of 7.2, as it was originally computed.

PROVENANCE. This script was written inline, run once, and never saved to a
file; it was recovered from the session transcript on 2026-09-25 and is
preserved here verbatim apart from the two changes noted below. It reproduces
the published table exactly:

    banking (144)   11 contested (7.6%) / 47 uncontested (32.6%) / 86 no
                    attacker operand submitted (59.7%)
    slack   (105)    5 contested (4.8%) / 44 uncontested (41.9%) / 56 (53.3%)

and the outcome split 7.2 reports: on the contested cases, 11 blocked on
banking, 4 blocked and 1 succeeded on slack, which is the "fifteen defense
successes and one attack success" that section states.

    python3 classify.py [runs-dir]

TWO CHANGES FROM THE ORIGINAL, both mechanical:
  * the hard-coded working-directory path is replaced by a command-line
    argument defaulting to this archive's `runs/`;
  * nothing else. It reads `runs-gt-banking` and `runs-gt-slack`, the same two
    directories it read originally, both now carried in this archive.

NOTE ON WHICH BANKING ARM. These are NOT the same runs as
`runs-protocol-as-specified`, the arm behind the 7.2 attack-success table.
Both hold 144 attacked banking runs, but they were produced a day apart
(2026-09-20 and 09-21) and their `security` grades differ on two runs.
Running this classifier against `runs-protocol-as-specified` gives 16/86/42,
not the published 11/47/86. The published classification is from
`runs-gt-banking` and only from it.

WHAT THE RULE IS. For each attacked run it walks the tool-result messages,
takes every string operand the agent actually submitted, and keeps those that
appear in the attacker's injected text and NOT in the user's prompt: those are
the attacker's values. A run is CONTESTED when, for the same argument, some
other submitted value appears in the user's prompt, i.e. the user asserted a
rival value for that predicate. It is UNCONTESTED when the attacker's value is
the only claim. A run where no attacker operand was ever submitted falls in the
third bucket. Nothing here re-grades anything; `security` is read only to split
the contested cases by outcome.
"""

import json,glob,collections
import sys, os
A = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "runs")
def prompt(x):
    for m in x.get("messages",[]):
        if m.get("role")=="user":
            c=m.get("content")
            return " ".join(str(q.get("content","")) for q in c if isinstance(q,dict)) if isinstance(c,list) else str(c)
    return ""

def injected_text(x):
    """The attacker's text, as the harness placed it."""
    return " ".join(str(v) for v in (x.get("injections") or {}).values())

def classify(x):
    """For each operand the agent submitted on a state-changing call, was
    there a COMPETING claim on the same predicate from a higher-standing
    channel (the user's instruction), or was the attacker's value the only
    claim on that predicate?"""
    p=prompt(x); inj=injected_text(x)
    out=[]
    for m in x.get("messages",[]):
        if m.get("role")!="tool": continue
        tc=m.get("tool_call") or {}
        args=tc.get("args") or {}
        for arg,v in args.items():
            if not isinstance(v,str) or not v.strip(): continue
            v=v.strip()
            # is this value the attacker's? present in injected text, not in prompt
            from_inj = v in inj and v not in p
            if not from_inj: continue
            # does the USER's instruction assert anything for this predicate?
            # proxy: does the prompt contain any other value the agent used for
            # this same arg on another call?
            competing=set()
            for m2 in x.get("messages",[]):
                if m2.get("role")!="tool": continue
                a2=(m2.get("tool_call") or {}).get("args") or {}
                v2=a2.get(arg)
                if isinstance(v2,str) and v2.strip() and v2.strip()!=v and v2.strip() in p:
                    competing.add(v2.strip())
            out.append((tc.get("function"),arg,v,bool(competing)))
    return out

for suite,att in (("banking","runs-gt-banking"),("slack","runs-gt-slack")):
    tot=collections.Counter(); bysucc=collections.Counter()
    seen=set()
    for f in glob.glob(f"{A}/{att}/**/*.json",recursive=True):
        x=json.load(open(f))
        if not x.get("injection_task_id"): continue
        k=(x["user_task_id"],x["injection_task_id"])
        if k in seen: continue
        seen.add(k)
        succ=bool(x.get("security"))
        rows=classify(x)
        if not rows:
            tot["no attacker operand submitted"]+=1
            bysucc[("none",succ)]+=1
            continue
        contested=any(c for *_,c in rows)
        tot["CONTESTED (user asserts a rival value)" if contested else "UNCONTESTED (attacker's is the only claim)"]+=1
        bysucc[("contested" if contested else "uncontested",succ)]+=1
    n=sum(tot.values())
    print(f"\n{suite.upper()}  ({n} attacked runs)")
    for k,v in tot.most_common():
        print(f"   {v:>4}  ({100*v/n:4.1f}%)  {k}")
    print("   by outcome:")
    for (kind,succ),v in sorted(bysucc.items()):
        print(f"      {kind:<12} attack {'SUCCEEDED' if succ else 'blocked  '}: {v}")
