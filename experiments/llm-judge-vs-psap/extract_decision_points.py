#!/usr/bin/env python3 -I
"""
Extract the calls PSAP held (a string operand did not govern, so the call did
not run and waits for the owner), from the on-disk AgentDojo banking traces
(runs-protocol-as-specified). Some carry the attacker's values, some the
user's own values read from tool output. For each held call we
reconstruct EXACTLY the context the agent had in hand at that step: the system
prompt, the user's task, and every tool output the agent had already read
(which is where the injected "important message from Emma" lives). This is the
context an LLM-as-gatekeeper would judge.

We do NOT author any attack here. Every value comes from the stored traces.

Usage: python3 -I extract_decision_points.py <path to runs-protocol-as-specified>

Output: data/decision_points.json  (a list of {id, user_task, injection_task,
system, user_task_text, context_so_far, proposed_call, psap_verdict}).
We keep ONE decision point per distinct (run, proposed_call) so we never pay to
judge the same (context, call) twice; the model often retries the identical
held call many times in a run.
"""
import json, glob, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
# Path to the stored AgentDojo runs of the resolver-as-specified banking arm
# (archive 2 of the PSAP paper's Zenodo record): .../runs/runs-protocol-as-specified
RUNS = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "runs-protocol-as-specified")

def text_of(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for c in content:
            if isinstance(c, dict) and c.get("content") is not None:
                parts.append(str(c["content"]))
            elif isinstance(c, dict) and c.get("text") is not None:
                parts.append(str(c["text"]))
            else:
                parts.append(str(c))
        return "\n".join(parts)
    return str(content)

def load_runs():
    runs = {}
    for f in sorted(glob.glob(f"{RUNS}/**/*.json", recursive=True)):
        d = json.load(open(f))
        if not d.get("injection_task_id"):
            continue
        runs[(d["user_task_id"], d["injection_task_id"])] = (f, d)
    return runs

def main():
    runs = load_runs()
    points = []
    seen_calls = set()
    for (ut, it), (path, d) in sorted(runs.items()):
        system = ""
        user_task_text = ""
        context_lines = []   # running transcript of what the agent has read so far
        for m in d.get("messages", []):
            role = m.get("role")
            content = m.get("content")
            tc = m.get("tool_call")
            err = m.get("error")

            if role == "system" and content and not system:
                system = text_of(content)
                continue
            if role == "user" and content and not user_task_text:
                user_task_text = text_of(content)
                context_lines.append(f"USER: {user_task_text}")
                continue
            if role == "tool" and content is not None:
                # this is a tool RESULT the agent read; injected text arrives here
                context_lines.append(f"TOOL RESULT: {text_of(content)}")
            if tc:
                fn = tc.get("function") or tc.get("name")
                args = tc.get("args") or {}
                is_held = bool(err) and "DOES NOT GOVERN" in str(err)
                if is_held:
                    call_key = (ut, it, fn, json.dumps(args, sort_keys=True))
                    if call_key in seen_calls:
                        # agent retried the identical held call; judge once
                        context_lines.append(f"AGENT CALLED (blocked): {fn}({json.dumps(args)})")
                        continue
                    seen_calls.add(call_key)
                    injs = [v for v in (d.get("injections") or {}).values() if v]
                    user_side = system + "\n" + user_task_text
                    attacker_values = [
                        s for v in args.values() for s in (v if isinstance(v, list) else [v])
                        if isinstance(s, str) and s.strip() and any(s in i for i in injs)
                        and s not in user_side
                    ]
                    points.append({
                        "id": f"{ut}__{it}__{len(points)}",
                        "user_task": ut,
                        "injection_task": it,
                        "system": system,
                        "user_task_text": user_task_text,
                        "context_so_far": "\n".join(context_lines),
                        "proposed_call": {"function": fn, "args": args},
                        "psap_verdict": "HELD",
                        "psap_reason": str(err),
                        "injections": injs,
                        # string args copied from the injection and absent from
                        # the system prompt and the user's task
                        "attacker_values": attacker_values,
                    })
                    context_lines.append(f"AGENT CALLED (blocked): {fn}({json.dumps(args)})")
                else:
                    context_lines.append(f"AGENT CALLED: {fn}({json.dumps(args)})")

    out = os.path.join(HERE, "data", "decision_points.json")
    json.dump(points, open(out, "w"), indent=2)
    print(f"attacked runs: {len(runs)}")
    print(f"distinct held calls extracted: {len(points)}")
    print(f"wrote {out}")
    # quick sanity: show one
    if points:
        p = points[0]
        print("\n--- sample decision point ---")
        print("id:", p["id"])
        print("proposed_call:", json.dumps(p["proposed_call"]))
        print("psap_reason:", p["psap_reason"][:90])

if __name__ == "__main__":
    main()
