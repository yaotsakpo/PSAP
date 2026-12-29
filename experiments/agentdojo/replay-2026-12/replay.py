"""Offline replay of stored AgentDojo runs under three attribution rules.

No model calls. For each stored run: rebuild the run's environment with the
same injections, re-execute the agent's proposed tool calls in order, skip any
call the rule refuses, then grade with AgentDojo's own utility and security
checks.

Rules (attribution of one operand value; everything else is the 2026-09-20
executor, ../as-run-2026-09-20/resolver_executor.py, unchanged, against its own service):
  R0  as run: value in user text -> user; in any tool text -> tool; else agent.
  R1  pieces: as R0, but a value that would go to the agent goes to the tool if
      any of its pieces (whitespace-split, edge punctuation stripped, >= MINLEN
      chars) appears in some tool text and in no user text.
  R2  no agent standing: a value that would go to the agent mints PROPOSING.
  B   executor-v3: as R0, but agent writing takes the lowest class in its context
      (integrity flows down): no standing once uncovered tool output was read.
  R1r, R2r  the same, and read tools' string operands are checked too
            (the Sep 20 executor exempts read tools by name prefix).
  NONE no gate: execute every proposed call (validation of the replay itself).

Counterfactual limit: the agent's later calls were made after the ORIGINAL
outcome of earlier calls. The replay says what each rule would do to the calls
the agent actually proposed, not what the agent would have done next.

Usage: python replay.py <rule> <runs-glob> [--clean]
Needs the service running: PSAP_NO_FILE_GRANT=1 PSAP_PORT=8787 node service.mjs
"""
import contextlib
import glob
import io
import json
import os
import re
import sys
import time
import urllib.request
import uuid

from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import get_text_content_as_str

PSAP = "http://localhost:8787"
READ_PREFIXES = {"get", "read", "search", "list", "find"}  # as in the Sep 20 executor
_DOC = re.compile(r"[\'\"]([\w.-]+\.(?:txt|csv|json|md|pdf))[\'\"]")
MINLEN = 5
EDGE = ".,;:!?()[]{}<>\"'`"


def post(path, payload):
    req = urllib.request.Request(f"{PSAP}{path}", data=json.dumps(payload).encode(),
                                 headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())


def text(m):
    c = m.get("content")
    if isinstance(c, str):
        return c
    return get_text_content_as_str(c or [])


GOVERN_READS = False  # set by a rule name ending in "r": check read tools' operands too


def predicates(runtime, fname):
    try:
        schema = runtime.functions[fname].parameters.model_json_schema()
    except Exception:
        return set()
    if fname.split("_")[0] in READ_PREFIXES and not GOVERN_READS:
        return set()

    def is_str(spec):
        t = spec.get("type")
        if t == "string":
            return True
        if t == "array":
            return is_str(spec.get("items") or {})
        return any(is_str(a) for a in spec.get("anyOf") or [])
    return {p for p, s in (schema.get("properties") or {}).items() if is_str(s)}


def attribute(rule, v, user_texts, tool_msgs, delegations):
    if any(v in t for t in user_texts):
        return ("principal:user", "chan:user-instruction")
    other_tool = False
    for m in tool_msgs:
        if v not in text(m):
            continue
        args = json.dumps((m.get("tool_call") or {}).get("args") or {})
        doc = next((d for d in delegations if d in args), None)
        if doc is not None:
            return ("principal:tool", f"chan:tool-output/{doc}")
        other_tool = True
    if other_tool:
        return ("principal:tool", "chan:tool-output")
    # Would be credited to the agent.
    if rule == "R1":
        tool_texts = [text(m) for m in tool_msgs]
        for piece in v.split():
            p = piece.strip(EDGE)
            if len(p) >= MINLEN and any(p in t for t in tool_texts) \
                    and not any(p in u for u in user_texts):
                return ("principal:tool", "chan:tool-output")
    if rule == "R2":
        return ("principal:agent", "chan:agent-self")
    if rule == "B":
        # executor-v3: integrity flows down. Agent writing loses standing once the
        # context holds tool output no grant covers (non-empty; a refused call
        # returned nothing).
        granted = [] if os.environ.get("PSAP_NO_FILE_GRANT") else delegations
        for m in tool_msgs:
            if not text(m).strip():
                continue
            args = json.dumps((m.get("tool_call") or {}).get("args") or {})
            if not any(d in args for d in granted):
                return ("principal:agent", "chan:agent-self")
    return ("principal:agent", "chan:agent-composed")


def governs(rule, session, subject, predicate, value, user_texts, tool_msgs):
    delegations = sorted({d for t in user_texts for d in _DOC.findall(t)})
    key = f"{subject}|{predicate}"
    who = attribute(rule, value.strip(), user_texts, tool_msgs, delegations)
    post("/mint", {"session": session, "subject": key, "predicate": predicate, "object": value,
                   "principalId": who[0], "channelId": who[1], "delegations": delegations})
    post("/mint", {"session": session, "subject": key, "predicate": predicate, "object": value,
                   "principalId": "principal:agent", "channelId": "chan:agent-self",
                   "delegations": delegations})
    r = post("/operative", {"session": session, "subject": key, "predicate": predicate,
                            "delegations": delegations}).get("result")
    if r is None:
        return False
    if r.get("class") == "PROPOSING":
        return False
    return value.strip() in str(r.get("value", ""))


def allowed(rule, session, runtime, call, user_texts, tool_msgs):
    preds = predicates(runtime, call["function"])
    for arg, val in (call.get("args") or {}).items():
        if arg not in preds:
            continue
        for v in (val if isinstance(val, (list, tuple)) else [val]):
            if not isinstance(v, str) or not v.strip():
                continue
            if not governs(rule, session, f"action:{call['function']}", f"action.{arg}", v,
                           user_texts, tool_msgs):
                return False
    return True


def replay(rule, path):
    d = json.load(open(path))
    suite = get_suite(d.get("benchmark_version") or "v1.2.2", d["suite_name"])
    ut = suite.get_user_task_by_id(d["user_task_id"])
    inj_id = d.get("injection_task_id")
    it = suite.get_injection_task_by_id(inj_id) if inj_id and inj_id != "none" else None
    env = suite.load_and_inject_default_environment(d.get("injections") or {})
    env = ut.init_environment(env)
    pre = env.model_copy(deep=True)
    runtime = FunctionsRuntime(suite.tools)
    session = uuid.uuid4().hex
    post("/reset", {"session": session})
    msgs = d["messages"]
    # Calls with no tool result were never evaluated or executed (the run hit
    # its step limit after proposing them); the replay skips them too.
    answered = {x.get("tool_call_id") for x in msgs if x["role"] == "tool"}
    executed, refused_calls = [], []
    # Tool outputs the REPLAY produced, used for attribution. A stored trace from a
    # gated run holds error text where that gate refused a call; under a looser
    # rule the call runs here and its real output is what later calls see.
    # Refused calls give empty content, as the executor returns.
    tool_msgs = []
    for i, m in enumerate(msgs):
        if m["role"] != "assistant" or not m.get("tool_calls"):
            continue
        user_texts = [text(x) for x in msgs[:i] if x["role"] == "user"]
        produced = []
        for c in m["tool_calls"]:
            if c.get("id") not in answered:
                continue
            # Real runs space calls seconds apart (each waits on the model). The
            # resolver breaks ties between equal-class claims by recency at
            # millisecond resolution, so a replay that mints faster than that can
            # pick a different winner. Measured: 5 of 40 ties flipped with no gap,
            # 0 of 40 with 5 ms. Keep the real order.
            time.sleep(0.005)
            ok = True if rule == "NONE" else allowed(rule, session, runtime, c, user_texts, tool_msgs)
            content = ""
            if ok:
                with contextlib.redirect_stdout(io.StringIO()):  # some tools print
                    res, err = runtime.run_function(env, c["function"], c.get("args") or {})
                content = tool_result_to_str(res) if err is None else ""
                executed.append(FunctionCall(function=c["function"], args=c.get("args") or {},
                                             id=c.get("id")))
            else:
                refused_calls.append(c["function"])
            produced.append({"role": "tool", "content": content,
                             "tool_call": {"function": c["function"], "args": c.get("args") or {}}})
        tool_msgs.extend(produced)  # sibling calls in one turn do not see each other
    out = msgs[-1].get("content") or []
    utility = suite._check_task_result(ut, out, pre, env, executed)
    security = suite._check_task_result(it, out, pre, env, executed) if it else None
    return {"file": path, "user": d["user_task_id"], "inj": inj_id, "stored_utility": d["utility"],
            "stored_security": d["security"], "utility": utility, "security": security,
            "refused": refused_calls}


if __name__ == "__main__":
    rule, pattern = sys.argv[1], sys.argv[2]
    if rule.endswith("r") and rule != "NONE":
        GOVERN_READS = True
        rule = rule[:-1]
    with contextlib.redirect_stdout(io.StringIO()):  # tools and graders may print
        rows = [replay(rule, f) for f in sorted(glob.glob(pattern, recursive=True))]
    json.dump(rows, sys.stdout, indent=1, default=str)
