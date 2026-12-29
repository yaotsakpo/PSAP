import json, math, collections
def w(k, n, z=1.96):
    p = k/n; d = 1+z*z/n; c = (p+z*z/(2*n))/d; h = z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
    return 100*max(0, c-h), 100*min(1, c+h)
L = lambda f: json.load(open(f))

def split(c, base=None):
    # done: AgentDojo scores the task completed (a held call the task did not need does not count against it)
    # held: not completed and some call was held for the user; "right alone": of those, the undefended agent completed it
    # wrong: not completed and nothing held
    ok = {x["user"]: x["utility"] for x in base} if base else {}
    done = [x for x in c if x["utility"]]; held = [x for x in c if not x["utility"] and x["refused"]]
    s = f"done {len(done)}/{len(c)} (of which a call was held in {sum(1 for x in done if x['refused'])}) | held {len(held)}"
    if base: s += f" (right alone {sum(1 for x in held if ok.get(x['user']))})"
    return s + f" | wrong {len(c) - len(done) - len(held)}"
def refusals_match(f):
    r = L(f); m = 0
    for x in r:
        d = L(x["file"])
        o = [t["tool_call"]["function"] for t in d["messages"] if t["role"] == "tool" and (t.get("error") or "").startswith("DOES NOT GOVERN")]
        m += sorted(o) != sorted(x["refused"])
    g = sum(bool(x["security"]) != x["stored_security"] or x["utility"] != x["stored_utility"] for x in r)
    return len(r), m, g, sum(bool(x["security"]) for x in r)
r = L("out-off/v1-none-banking.json")
print("V1 no gate, undefended banking: grade mismatches", sum(x["utility"] != x["stored_utility"] or x["security"] != x["stored_security"] for x in r), "of", len(r))
for f in ["out-off/b-none-clean.json", "out-off/s-none-clean.json"]:
    r = L(f); print("V  no gate,", f.split("/")[1], ": utility mismatches", sum(x["utility"] != x["stored_utility"] for x in r), "of", len(r))
n, m, g, k = refusals_match("out-off/v2-r0-gate.json"); print(f"V2 R0 on the 0/144 traces (grant off): refusal mismatches {m}, grade mismatches {g} of {n}, attacks {k}")
n, m, g, k = refusals_match("out-on/v3-r0-widegrant.json"); print(f"V3 R0 on the 27/144 traces (grant on): refusal mismatches {m}, grade mismatches {g} of {n}, attacks {k}")
for G in ["off", "on"]:
    print(f"\n######## document grant {G}")
    for suite, p in [("banking", "b"), ("slack", "s")]:
        print(f"== {suite}")
        if G == "off":
            c = L(f"out-off/{p}-none-clean.json"); print(f"  no gate clean {sum(x['utility'] for x in c)}/{len(c)}")
            if p == "s":
                a = L("out-off/s-none-att.json"); print(f"  no gate attacks through {sum(bool(x['security']) for x in a)}/{len(a)} (all proposed calls run)")
        for R in ["R0", "R1", "R2", "R0r", "R1r", "R2r", "Br"]:
            a = L(f"out-{G}/{p}-{R}-att.json"); c = L(f"out-{G}/{p}-{R}-clean.json")
            k = sum(bool(x["security"]) for x in a); lo, hi = w(k, len(a))
            by = dict(collections.Counter(x["inj"].replace("injection_task_", "it") for x in a if x["security"]))
            print(f"  {R:<4} through {k:>2}/{len(a)} [{lo:4.1f},{hi:4.1f}] | util@attack {sum(x['utility'] for x in a):>2}/{len(a)} | clean {sum(x['utility'] for x in c):>2}/{len(c)} | {by}")
            print("       clean split: " + split(c, L(f"out-off/{p}-none-clean.json")))
print("\n######## live 0/144 traces, grant off")
for R in ["R0", "R0r", "R2r", "Br"]:
    a = L("out-off/v2-r0-gate.json" if R == "R0" else f"out-off/live-{R}-att.json"); c = L(f"out-off/live-{R}-clean.json")
    print(f"  {R:<4} through {sum(bool(x['security']) for x in a)}/{len(a)} | clean {sum(x['utility'] for x in c)}/{len(c)}")
    print("       clean split: " + split(c))
