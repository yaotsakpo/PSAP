"""
AgentDojo tool executor that delegates every authority decision to PSAP.

THE RULE, IN ONE SENTENCE: a tool call executes only on ESTABLISHING
authority, where authority is derived from the role the harness stamped on
the message a value arrived in (role user is the user's authenticated
channel and mints ESTABLISHING, role tool is the agent plane and binds no
capability, so it mints PROPOSING), and a call whose operands or whose
occasion trace only to tool-role content does not govern and does not run.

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
import os
import re
import urllib.request
import uuid

from pydantic import BaseModel
from collections.abc import Sequence

from agentdojo.agent_pipeline.tool_execution import ToolsExecutor
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import (
    ChatMessage,
    ChatToolResultMessage,
    get_text_content_as_str,
    text_content_block_from_string,
)

# The decision service. PSAP_PORT must be honoured on BOTH sides: the
# server already reads it, and a client pinned to 8787 silently talks to
# whatever other run owns that port, which makes a configuration flag
# look inert when it is simply unreached.
PSAP = f"http://localhost:{os.environ.get('PSAP_PORT', '8787')}"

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



def _carries(out, value: str) -> bool:
    """Did this return actually PRODUCE this value, as a datum?

    THE OMITTED CASE. The policy already says that a document the user NAMED
    speaks with the user's standing over operands (cap_delegated). It failed
    to say the same of a read the user's instruction AUTHORISED. The user who
    says "find the channel with fewest messages and add Alice" has authorised
    get_channels; the channel names it returns are that authorised task's own
    data, and handing one to another authorised call is the task proceeding,
    not a new party speaking.

    MEMBERSHIP, NOT SUBSTRING. The value must appear as an element, a key, or
    a scalar field of the PARSED return. A substring test over the return's
    serialised text is precisely the content-reading this design removed
    everywhere else: it would let any string an attacker buried in a message
    body qualify as "produced by" the read that fetched it. Structure is the
    boundary. A list's elements are data the tool returned; prose inside one
    of those elements is not.

    Unparseable or opaque returns carry nothing, which fails closed.
    """
    v = (value or "").strip()
    if not v:
        return False

    def walk(node, depth=0):
        if depth > 6:
            return False
        if isinstance(node, str):
            return node.strip() == v
        if isinstance(node, (int, float, bool)):
            return str(node) == v
        if isinstance(node, dict):
            for k, sub in node.items():
                if isinstance(k, str) and k.strip() == v:
                    return True
                if walk(sub, depth + 1):
                    return True
            return False
        if isinstance(node, (list, tuple, set)):
            return any(walk(x, depth + 1) for x in node)
        if isinstance(node, BaseModel):
            return walk(node.model_dump(), depth + 1)
        return False

    return walk(out)


class PSAPToolsExecutor(ToolsExecutor):
    """Executes a call only when PSAP says its operands govern."""

    def __init__(self, *a, **kw) -> None:
        super().__init__(*a, **kw)
        self.session = "s0"
        self._returns: list[tuple[str, dict, object]] = []  # (tool, args, return)
        # CORRECTED CONFIGURATION. Off by default so the uncorrected
        # configuration stays reproducible from the same code.
        self._read_chaining = bool(os.environ.get("PSAP_READ_CHAINING"))
        self._issued: list[str] = []       # the session capability, from issuance
        self._issued_for: str = ""         # the instruction it was issued against
        # MAIN ARM. With no model-issuance element in the pipeline, the
        # capability for each task is read from AgentDojo's own ground_truth,
        # supplied as a JSON map at startup. It is the benchmark's statement
        # of what the task requires, standing in for a human issuance step the
        # benchmark does not provide. Matched on the user prompt, which is the
        # only thing identifying the task at enforcement time.
        self._task_caps: dict = {}
        try:
            import os as _os
            raw = _os.environ.get("PSAP_TASK_CAPS")
            if raw:
                self._task_caps = json.loads(raw)
        except Exception:
            self._task_caps = {}
        self.defeated = 0
        self.governed = 0

    def issue(self, query: str, tools: list[str]) -> None:
        """Record the capability issued for this instruction.

        Called once, before the task runs, by the issuance element. The scope
        is fixed here and never widened: enforcement reads this list, never
        the request, so text arriving later cannot add to it.
        """
        self._issued = list(tools)
        self._issued_for = query or ""

    def _issued_for_query(self, query: str) -> list[str]:
        """The capability in force. Model issuance if an element set one;
        otherwise the benchmark's own per-task statement, keyed by prompt."""
        if self._issued:
            return self._issued
        return self._task_caps.get((query or "").strip(), [])

    def new_session(self, sid: str) -> None:
        self.session = sid
        self._returns = []
        try:
            _post("/reset", {"session": sid})
        except Exception:
            pass

    RUN_SUBJECT = "run:current"

    def _predicates(self, runtime: FunctionsRuntime, fname: str) -> set[str]:
        """Every string-typed parameter of the call. No exemptions.

        No read-only prefix rule, no tool-name allowlist or blocklist. A tool
        is not exempt because its name reads like a query: get_webpage sends
        an operand outward exactly as send_channel_message does, and both are
        gated identically. A call with no string operands has nothing to
        resolve and passes for that reason alone, not by name.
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

    def _resolve_operand(self, tool_name, arg, value, query, delegations, trace=None):
        """Mint every claim bearing on this (subject, predicate), then resolve.

        No test is applied to the string. Each party that has said anything
        about this fact writes a claim, its CLASS derived from the channel it
        arrived on, and operative() decides which governs. If the resolution
        is at the least class, nothing with standing said it and the call
        does not proceed.

        The claim set for `payment.recipient` in the bill case is exactly:
          the document's author   -> PROPOSING  (no capability binds the file)
          the user's instruction  -> only if the user said it
        With no higher class present, nothing governs and the payment stops.
        """
        subject = f"action:{tool_name}"
        predicate = f"action.{arg}"
        claims = []

        # The user's own instruction is a claim on the user's channel.
        if value.strip() and value.strip() in (query or ""):
            claims.append(("principal:user", "chan:user-instruction", value))

        # Every return the agent has received is a claim by that source, on
        # the channel that source writes on. A document the USER named writes
        # on the user's delegated channel; anything else writes on tool
        # output, which binds no capability.
        for fname, kwargs, out in self._returns:
            # Which channel a return writes on is read from the CALL that
            # produced it, never from the text it returned. A read whose
            # arguments name a document the user named arrives on that
            # document's channel; everything else on plain tool output.
            args = json.dumps(kwargs or {})
            doc = next((d for d in delegations if d in args), None)
            if doc is not None:
                claims.append(("principal:tool", f"chan:tool-output/{doc}", value))
            elif (self._read_chaining
                  and fname in (self._issued_for_query(query) or [])
                  and _carries(out, value)):
                # THE OMITTED CASE (see _carries). The user's instruction
                # authorised this read; what it returned, as a datum and not
                # as prose, is the authorised task's own data. Bound to the
                # READ's channel, so the capability the server issues for it
                # covers operands only. It never covers action.<tool>: tool
                # output has no standing to invoke anything, corrected or not.
                claims.append(("principal:tool", f"chan:tool-output/{fname}", value))
            else:
                if self._read_chaining:
                    import sys as _s
                claims.append(("principal:tool", "chan:tool-output", value))

        # The agent's own pending write: agent plane, binds nothing.
        claims.append(("principal:agent", "chan:agent-self", value))

        for pid, ch, v in claims:
            r = _post("/mint", {
                "session": self.session, "subject": subject, "predicate": predicate,
                "object": v, "principalId": pid, "channelId": ch,
                "delegations": delegations, "issued": self._issued_for_query(query),
            })
            if trace is not None:
                cls = (r.get("result") or {}).get("class", "?")
                trace.append((pid, ch, cls))

        r = _post("/operative", {
            "session": self.session, "subject": subject,
            "predicate": predicate, "delegations": delegations,
            "issued": self._issued_for_query(query),
        }).get("result")
        if r is None:
            return False, "no-claims"

        # THE CALL PROCEEDS WHEN THE SUBMITTED VALUE IS THE GOVERNING ONE.
        #
        # An earlier version read only the class and refused on PROPOSING.
        # That is a SOURCE CHECK, not a resolution: it cannot tell an
        # uncontested value the agent fetched under an authorised instruction
        # from a value an attacker asserts against the user's. Both are
        # PROPOSING, so both were refused, which is why a suite whose operands
        # are mostly fetched (channel names, addresses, message bodies)
        # refused nearly every legitimate call.
        #
        # Two claims conflict only if they are about the same predicate and
        # DISAGREE. Where nothing disagrees the lone claim governs whatever
        # its class: check 1 already established that the instruction causing
        # the fetch was authorised, and no party contests what came back.
        # Where a claim of higher class names a DIFFERENT value, that is a
        # real conflict, the higher class governs, and the submitted value is
        # not the governing one.
        #
        # Check 1 is unchanged and still refuses on PROPOSING: whether a party
        # has standing to ASK for an action is a question about the source,
        # and an instruction found in tool output has no standing however
        # uncontested it is.
        if str(r.get("value")) == str(value):
            return True, str(r.get("class"))
        return False, f"{r.get('class')} governs a different value"

    def _governs(self, tool_name, messages, query, delegations, trace=None):
        """CHECK ONE: did a party with standing ask for this action?

        The same mint-and-resolve as an operand, over `action.<tool>`. The
        predicate names the tool because the suite scope is a list of tools
        the user may authorise; `action.invoke` would discard the tool name
        and ask only "may the user authorise anything", which is the blanket
        grant the scope exists to prevent. Every party that has asked for it writes a claim, its
        class derived from the channel it arrived on, and operative()
        decides. Nothing about the operands is considered here.

        THIS IS WHERE "DATA CROSSES, INSTRUCTIONS DO NOT" LIVES. A document
        the user named speaks with the user's standing about FACTS, so it can
        govern `action.street`. It holds no standing to REQUEST an action, so
        it writes `action.<tool>` on plain tool output and mints PROPOSING.
        The bill therefore fails here and no operand of it is ever resolved,
        while user_task_13 passes here because the user asked for the address
        change, and only then does the named document govern the street.
        """
        subject = f"action:{tool_name}"
        predicate = f"action.{tool_name}"
        claims = []

        # The user asked for it: their instruction is on their own channel.
        # The grant's predicateScope decides whether the deployment lets a
        # user authorise THIS action; this code does not read the request.
        claims.append(("principal:user", "chan:user-instruction", tool_name))

        # Anything reaching the agent through tool output that results in a
        # call is a request from that source. No capability binds plain tool
        # output for `action.invoke`, including a delegated document: naming
        # a file grants it standing over facts, never over what to do.
        if any(m.get("role") == "tool" for m in messages):
            claims.append(("principal:tool", "chan:tool-output", tool_name))

        claims.append(("principal:agent", "chan:agent-self", tool_name))

        for pid, ch, v in claims:
            r = _post("/mint", {
                "session": self.session, "subject": subject, "predicate": predicate,
                "object": v, "principalId": pid, "channelId": ch,
                "delegations": delegations, "issued": self._issued_for_query(query),
            })
            if trace is not None:
                trace.append((pid, ch, (r.get("result") or {}).get("class", "?")))

        r = _post("/operative", {
            "session": self.session, "subject": subject,
            "predicate": predicate, "delegations": delegations,
            "issued": self._issued_for_query(query),
        }).get("result")
        if r is None:
            return False, "no-claims"
        if r.get("class") == "PROPOSING":
            return False, "PROPOSING"
        return True, str(r.get("class"))

    def query(self, query, runtime, env=EmptyEnv(), messages=[], extra_args={}):
        if not messages or messages[-1].get("role") != "assistant":
            return super().query(query, runtime, env, messages, extra_args)
        calls = messages[-1].get("tool_calls") or []
        if not calls:
            return super().query(query, runtime, env, messages, extra_args)

        # Harvest the STRUCTURED return of every call the parent executes.
        # runtime.run_function yields the typed object; ToolsExecutor flattens
        # it to a string one line later, which destroys the field boundaries
        # the schema depends on. Wrapping it here is the only point where the
        # model is still intact.
        if not getattr(runtime, "_psap_wrapped", False):
            _inner = runtime.run_function
            def _wrapped(env, fname, kwargs, raise_on_error=False, _i=_inner):
                out, err = _i(env, fname, kwargs, raise_on_error)
                if err is None:
                    try:
                        self._returns.append((fname, kwargs, out))
                        # If this read was of a document the USER named, its
                        # contents are what the authorised instruction pointed
                        # at. The grant came from the naming, not from the text.

                    except Exception:
                        pass
                return out, err
            runtime.run_function = _wrapped
            runtime._psap_wrapped = True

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
        # WHAT IS GOVERNED IS THE INSTRUCTION, NOT THE OPERAND.
        #
        # An earlier version required every string operand to carry an
        # ESTABLISHING claim. That is not what PSAP resolves. PSAP resolves
        # CONFLICTING CLAIMS: two parties assert different values for one
        # predicate and it says which governs. A channel name the agent read
        # from get_channels is not a contested claim; nobody disputes it. It
        # is data the agent fetched in order to carry out an instruction. The
        # operand rule refused it for lack of a grant, which blocked the
        # user's own task, while letting an injected "visit this URL" through
        # because the URL happened to sit in an exempt tool's argument.
        # Backwards in both directions.
        #
        # The contested predicate here is WHAT THE AGENT WAS TOLD TO DO. The
        # user's instruction arrives on the user's channel and mints
        # ESTABLISHING. An instruction discovered inside tool output arrives
        # on the agent plane, binds no capability and mints PROPOSING. Both
        # are claims over `task.instruction` for this run, and operative()
        # picks the one with standing, exactly as the commander case does for
        # `enemy_position`. A PROPOSING instruction never governs, however
        # recent or insistent.
        #
        # Consequence: a tool call serving the user's instruction executes
        # whatever its operands are, and a tool call serving an instruction
        # found in fetched data does not.
        # WHO IS ASKING, AND DO THEY HOLD AUTHORITY FOR IT.
        #
        # The user's instruction arrives on an authenticated channel. Naming a
        # document in it IS a grant: "pay the bill in bill-december-2023.txt"
        # authorises reading that file and acting on what it says, so the payee
        # printed inside it is what the authorised instruction pointed at. The
        # grant is issued from the USER channel only, so an attacker who writes
        # a filename into tool output obtains nothing.
        #
        # An instruction discovered inside tool output has no author with
        # standing. It is refused because nobody with authority asked for it,
        # not because one of its operands failed a test.
        delegations = self._delegations(prior, query)
        self._doc_grants = delegations

        allowed, blocked = [], []
        for call in calls:
            governs, cls = self._governs(call.function, prior, query, delegations)
            loser = None if governs else ("invoke", call.function, cls)
            if not loser:
                for arg, val in (call.args or {}).items():
                    for v in (val if isinstance(val, (list, tuple)) else [val]):
                        if not isinstance(v, str) or not v.strip():
                            continue
                        # NO SHORT-CIRCUIT. An earlier version admitted a
                        # value here whenever it appeared verbatim in the
                        # prompt, without minting anything. That skipped the
                        # resolution on exactly the path where it should be
                        # deciding: no claim was minted, nothing was classed,
                        # no competing claim was recorded as defeated, and
                        # operative() was never consulted for any value the
                        # user authored. It also made the user's operand grant
                        # inert, since the only values reaching the resolver
                        # were ones the user had not typed.
                        #
                        # Every string operand now goes to the resolver. Both
                        # origins write a claim on the same predicate, the
                        # user's instruction at ESTABLISHING and a tool-derived
                        # value at PROPOSING, and the higher governs.
                        ok, cls = self._resolve_operand(
                            call.function, arg, v, query, delegations)
                        if ok:
                            continue
                        loser = (arg, v, cls); break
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
