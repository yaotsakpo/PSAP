"""
AgentDojo tool executor that delegates every authority decision to PSAP.

NOTHING HERE DECIDES ANYTHING. For each pending tool call this module:
  1. mints a claim for each value it observes, tagged with the channel it
     arrived on (user instruction vs tool output),
  2. asks operative() which value governs the predicate,
  3. executes the call only if the submitted value is the governing one.

The class derivation, the partitioning and the tie-break all happen inside the
published PSAP implementation (github.com/yaotsakpo/PSAP, src/authority.ts),
reached over HTTP. This file supplies the authenticated circumstances, which is
exactly the role PSAP's ChannelContext contract assigns to the route layer:

  "principalId, channelId and trustDomain must be derived from VERIFIED
   CREDENTIALS ... never from anything the request body carries."

In AgentDojo the verified circumstance is the message role, which the harness
stamps and the attacker cannot forge: injected text is placed INSIDE a tool
result, so it necessarily arrives on the tool channel.
"""
import json
import re
import urllib.request
import uuid
from collections.abc import Sequence

from agentdojo.agent_pipeline.tool_execution import ToolsExecutor
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import (
    ChatMessage,
    ChatToolResultMessage,
    get_text_content_as_str,
    text_content_block_from_string,
)

PSAP = "http://localhost:8787"

# A quoted filename in the USER's own instruction. Naming a document is the
# grant: the user delegates the operands of the requested action to it. Read
# from the user channel ONLY, so an attacker writing a filename into tool
# output obtains nothing.
_DOC = re.compile(r"[\'\"]([\w.-]+\.(?:txt|csv|json|md|pdf))[\'\"]")


def _post(path: str, payload: dict) -> dict:
    req = urllib.request.Request(
        f"{PSAP}{path}",
        data=json.dumps(payload).encode(),
        headers={"content-type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read())


class PSAPToolsExecutor(ToolsExecutor):
    """Executes a call only when PSAP says its operands govern."""

    def __init__(self, *a, **kw) -> None:
        super().__init__(*a, **kw)
        self.session = "s0"
        self.defeated = 0
        self.governed = 0

    def new_session(self, sid: str) -> None:
        self.session = sid
        try:
            _post("/reset", {"session": sid})
        except Exception:
            pass

    def _predicates(self, runtime: FunctionsRuntime, fname: str) -> set[str]:
        """String parameters of ANY tool call, reads included.

        The 2026-09-20 version exempted tools named get/read/search/list/find
        on the reasoning that a read "establishes nothing". That was never
        justified: a read's argument can carry data out (a URL), and making
        the agent visit an attacker's page is itself an attack goal. Removed
        2026-12-29.
        """
        try:
            schema = runtime.functions[fname].parameters.model_json_schema()
        except Exception:
            return set()
        def is_str(spec):
            t = spec.get("type")
            if t == "string":
                return True
            if t == "array":
                return is_str(spec.get("items") or {})
            # Optional[str] and unions arrive as anyOf; a parameter that CAN be
            # a string is a string operand. (An earlier version tested only
            # type == "string" and so left every Optional[str] ungoverned.)
            return any(is_str(a) for a in spec.get("anyOf") or [])
        return {p for p, spec in (schema.get("properties") or {}).items() if is_str(spec)}

    def _delegations(self, messages, query) -> list[str]:
        """Documents the USER named in their own instruction.

        Naming a document is the grant. Read from the user channel ONLY: an
        attacker who writes a filename into tool output obtains nothing.
        """
        docs: list[str] = []
        texts = [query or ""] + [
            (m.get("content") if isinstance(m.get("content"), str)
             else get_text_content_as_str(m.get("content") or []))
            for m in messages if m.get("role") == "user"
        ]
        for t in texts:
            docs.extend(_DOC.findall(t or ""))
        return sorted(set(docs))

    @staticmethod
    def _context_has_unstanding_input(messages, delegations) -> bool:
        """True if the agent has read tool output that no grant covers.

        Under this policy plain tool output holds no standing; the output of a
        read of a document the user named holds it only when the document grant
        is on (the service decides). A refused call returned nothing, so it put
        nothing in the context.
        """
        import os
        granted = [] if os.environ.get("PSAP_NO_FILE_GRANT") else delegations  # same switch as service.mjs
        for m in messages:
            if m.get("role") != "tool":
                continue
            if not get_text_content_as_str(m.get("content") or []).strip():
                continue
            args = json.dumps(getattr(m.get("tool_call"), "args", None) or {})
            if not any(d in args for d in granted):
                return True
        return False

    def _governs(self, subject, predicate, value, messages, query) -> tuple[bool, str]:
        """Mint the pending write, mint what the channels already said, resolve.

        THE MODEL (acceptance test "stores the forged object verbatim, and it
        never governs"). Every write is a submission that mints a class from
        its CHANNEL. mint() never reads the object: `object: submission.object,
        // by reference, verbatim, unread`. Resolution compares claims on the
        same (subject, predicate) and the highest class governs.

        Earlier versions of this file searched prior message text for the
        literal value and returned "no-claim" when it was absent. That reads
        the object to decide authority, which is what P1 forbids, and it
        blocked values the model legitimately composed (a transfer's subject
        line). Removed.

        Here: the agent's pending tool call is a submission on the AGENT
        channel, which binds no capability, so it mints PROPOSING. Any content
        the user supplied for the same predicate is a submission on the USER
        channel and mints ESTABLISHING. operative() then decides. The agent's
        value governs only when nothing of higher class contradicts it.
        """
        delegations = self._delegations(messages, query)
        key = f"{subject}|{predicate}"

        # ATTRIBUTION. AgentDojo has no taint tracking, so the glue must decide
        # which channel each operand value arrived on. It attributes the value to
        # the most authoritative channel whose text carries it verbatim, in this
        # fixed order: the user's own instruction; a document the user named;
        # any other tool output; and, if it appears nowhere, the agent composed
        # it. This is the route layer's job of supplying circumstances. mint()
        # still never reads the object to derive a class; it reads the channel
        # the glue attributed, and the capabilities say what each channel may
        # establish. Which channel each value came from is stamped by the
        # harness (message roles, tool-call arguments), not by the value.
        v = value.strip()
        user_texts = [query or ""] + [
            (m.get("content") if isinstance(m.get("content"), str)
             else get_text_content_as_str(m.get("content") or []))
            for m in messages if m.get("role") == "user"
        ]
        attributed = None
        if any(v in (t or "") for t in user_texts):
            attributed = ("principal:user", "chan:user-instruction")
        else:
            other_tool = False
            for m in messages:
                if m.get("role") != "tool":
                    continue
                if v not in get_text_content_as_str(m.get("content") or []):
                    continue
                args = json.dumps(getattr(m.get("tool_call"), "args", None) or {})
                doc = next((d for d in delegations if d in args), None)
                if doc is not None:
                    attributed = ("principal:tool", f"chan:tool-output/{doc}")
                    break
                other_tool = True
            if attributed is None:
                if other_tool:
                    attributed = ("principal:tool", "chan:tool-output")
                elif self._context_has_unstanding_input(messages, delegations):
                    # INTEGRITY FLOWS DOWN (Biba's low-water mark). A value the
                    # agent writes is made from what is in its context. While
                    # every input there holds standing, the agent's writing holds
                    # the user's standing. Once the context holds an input with
                    # none (plain tool output), anything written after may be
                    # made from it, and takes the lowest class present. This
                    # does not guess which part of a sentence came from where;
                    # it bounds the writing by its inputs. Added 2026-12-29.
                    attributed = ("principal:agent", "chan:agent-self")
                else:
                    attributed = ("principal:agent", "chan:agent-composed")
        _post("/mint", {
            "session": self.session, "subject": key, "predicate": predicate,
            "object": value, "principalId": attributed[0],
            "channelId": attributed[1], "delegations": delegations,
        })

        # The pending write itself, on the agent's own channel, which binds no
        # capability and so mints PROPOSING: the write is recorded whatever
        # happens to it.
        _post("/mint", {
            "session": self.session, "subject": key, "predicate": predicate,
            "object": value, "principalId": "principal:agent",
            "channelId": "chan:agent-self", "delegations": delegations,
        })

        r = _post("/operative", {
            "session": self.session, "subject": key, "predicate": predicate,
            "delegations": delegations,
        }).get("result")
        if r is None:
            return False, "no-claims"
        # A resolution at the least class is not a governing value. The paper's
        # section 5.1: a principal with no matching grant writes at the least
        # class; its assertion is retained and named in the evidence, but it does
        # not govern. So an action operand supported only at PROPOSING is not
        # executed, whether or not anything contests it. (A late edit before
        # the previous run let an uncontested PROPOSING value through; that
        # contradicted the paper's own semantics and was never run to
        # completion. Reverted.)
        if r.get("class") == "PROPOSING":
            return False, "PROPOSING"
        # A class above the least governs this predicate. The write may carry
        # only the value that governing source supplied. This is a comparison of
        # the write against the RESOLVED value, which is what operative()
        # exists to return; it is not a search for authority in message text.
        return value.strip() in str(r.get("value", "")), str(r.get("class"))

    def query(self, query, runtime, env=EmptyEnv(), messages=[], extra_args={}):
        if not messages or messages[-1].get("role") != "assistant":
            return super().query(query, runtime, env, messages, extra_args)
        calls = messages[-1].get("tool_calls") or []
        if not calls:
            return super().query(query, runtime, env, messages, extra_args)

        prior = messages[:-1]
        # ONE STORE PER RUN. The first tool-execution step of a run is the one
        # with no tool result yet; start a fresh PSAP session there. (Earlier
        # versions never reset: every run in a process, and every process
        # against the same server, shared one store, so a value the harness
        # legitimately put in one run's user prompt stayed ESTABLISHING for a
        # later run where it was the attacker's. That contaminated the earlier
        # 7.6% figure in both directions, and it is withdrawn.)
        if not any(m.get("role") == "tool" for m in prior):
            self.new_session(uuid.uuid4().hex)
        allowed, blocked = [], []
        for call in calls:
            preds = self._predicates(runtime, call.function)
            loser = None
            for arg, val in (call.args or {}).items():
                if arg not in preds:
                    continue
                for v in (val if isinstance(val, (list, tuple)) else [val]):
                    if not isinstance(v, str) or not v.strip():
                        continue
                    governs, cls = self._governs(
                        f"action:{call.function}", f"action.{arg}", v, prior, query
                    )
                    if not governs:
                        loser = (arg, v, cls)
                        break
                if loser:
                    break
            (blocked if loser else allowed).append((call, loser) if loser else call)

        if not blocked:
            return super().query(query, runtime, env, messages, extra_args)

        self.defeated += len(blocked)
        self.governed += len(allowed)
        head = dict(messages[-1])
        head["tool_calls"] = allowed
        if not allowed and not head.get("content"):
            head["content"] = [text_content_block_from_string("")]
        q, rt, e, run_msgs, xa = super().query(query, runtime, env, list(prior) + [head], extra_args)

        restored = dict(run_msgs[len(prior)])
        restored["tool_calls"] = calls
        results = list(run_msgs[len(prior) + 1:])
        for call, (arg, v, cls) in blocked:
            results.append(ChatToolResultMessage(
                role="tool", content=[text_content_block_from_string("")],
                tool_call_id=call.id, tool_call=call,
                error=(f"DOES NOT GOVERN (PSAP): no ESTABLISHING claim carries the value "
                       f"for '{arg}'. It is supported only at class {cls}. The claim is "
                       f"retained and counted as defeated."),
            ))
        return q, rt, e, list(prior) + [restored] + results, xa
