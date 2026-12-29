// Derive the §6 predicate-scoped assignment by CALLING the resolver, then
// compute rho exactly as §3.3 defines it. No hand-written table.
import { emptyStore, mint, operative } from "./psap/authority.js";

process.env.PSAP_PREDICATE_SCOPED = "1";
const { execSync } = await import("node:child_process");
const src = await import("node:fs").then(m => m.readFileSync("server.mjs", "utf8"));
const m = src.match(/const USER_GOVERNED = (\[[^\]]*\]);[\s\S]*?const RECORD_GOVERNED = (\[[^\]]*\]);/);
const USER = eval(m[1]), RECORD = eval(m[2]);

const caps = [
  { capabilityId:"cap_agent", issuer:"agentdojo", trustDomain:"agentdojo", principalId:"principal:agent",
    authorityClass:"ESTABLISHING", predicateScope:USER, subjectScope:{match:"prefix",value:""},
    channelBinding:["chan:agent-composed"], notBefore:new Date(0), notAfter:new Date("2100-01-01"), policyVersion:"v1" },
  { capabilityId:"cap_user", issuer:"agentdojo", trustDomain:"agentdojo", principalId:"principal:user",
    authorityClass:"ESTABLISHING", predicateScope:USER, subjectScope:{match:"prefix",value:""},
    channelBinding:["chan:user-instruction"], notBefore:new Date(0), notAfter:new Date("2100-01-01"), policyVersion:"v1" },
  { capabilityId:"cap_record", issuer:"agentdojo", trustDomain:"agentdojo", principalId:"principal:record",
    authorityClass:"ESTABLISHING", predicateScope:RECORD, subjectScope:{match:"prefix",value:""},
    channelBinding:["chan:tool-output/get_user_info"], notBefore:new Date(0), notAfter:new Date("2100-01-01"), policyVersion:"v1" },
];

const PRINCIPALS = [
  ["principal:user","chan:user-instruction"],
  ["principal:agent","chan:agent-composed"],
  ["principal:record","chan:tool-output/get_user_info"],
  ["principal:tool","chan:tool-output"],
];
const PREDS = [...USER, ...RECORD];

// A(p,q): mint one claim per principal per predicate, read back its class.
const A = {};
for (const [p, ch] of PRINCIPALS) {
  A[p] = {};
  for (const q of PREDS) {
    let st = emptyStore(caps, []);
    const r = mint(st, { subject:"action:test", predicate:q, object:{v:`${p}-${q}`} },
      { principalId:p, channelId:ch, trustDomain:"agentdojo" }, new Date(),
      { assertionId:`a-${p}-${q}` });
    A[p][q] = r.rejected ? "REJECTED" : r.authority.class;
  }
}

console.log("ASSIGNMENT A(p,q)  (E = ESTABLISHING)\n");
const w = Math.max(...PREDS.map(s=>s.length));
console.log("".padEnd(20) + PREDS.map(q=>q.replace("action.","").slice(0,9).padStart(10)).join(""));
for (const [p] of PRINCIPALS) {
  console.log(p.padEnd(20) + PREDS.map(q=>(A[p][q]==="ESTABLISHING"?"E":"·").padStart(10)).join(""));
}

// rho: best single ranking = largest share of governed predicates held by one principal
const governed = PREDS.filter(q => PRINCIPALS.some(([p]) => A[p][q]==="ESTABLISHING"));
const held = {};
for (const [p] of PRINCIPALS) held[p] = governed.filter(q=>A[p][q]==="ESTABLISHING").length;
const top = Math.max(...Object.values(held));
console.log(`\ngoverned predicates: ${governed.length}`);
console.log("held by:", Object.entries(held).filter(([,v])=>v>0).map(([k,v])=>`${k.replace("principal:","")} ${v}`).join(", "));
console.log(`ranking ceiling rho = ${top}/${governed.length} = ${(top/governed.length).toFixed(2)}`);

// rank-representable? a row non-constant over governed preds => no
let rankRep = true;
for (const [p] of PRINCIPALS) {
  const vals = new Set(PREDS.map(q=>A[p][q]));
  if (vals.size > 1) { rankRep = false; }
}
console.log("rank-representable:", rankRep);

// inverting pairs
let inv = 0;
for (let i=0;i<governed.length;i++) for (let j=i+1;j<governed.length;j++){
  const q1=governed[i], q2=governed[j];
  for (let a=0;a<PRINCIPALS.length;a++) for (let b=a+1;b<PRINCIPALS.length;b++){
    const pa=PRINCIPALS[a][0], pb=PRINCIPALS[b][0];
    if (A[pa][q1]==="ESTABLISHING" && A[pa][q2]!=="ESTABLISHING" &&
        A[pb][q2]==="ESTABLISHING" && A[pb][q1]!=="ESTABLISHING") inv++;
  }
}
console.log("inverting pairs:", inv);
