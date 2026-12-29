// Every governed predicate, every principal pair that can conflict on it.
// Not three hand-picked cases: the full cross product the assignment supports.
import { emptyStore, mint, operative } from "./psap/authority.js";
import { readFileSync } from "node:fs";
const src = readFileSync("server.mjs","utf8");
const m = src.match(/const USER_GOVERNED = (\[[^\]]*\]);[\s\S]*?const RECORD_GOVERNED = (\[[^\]]*\]);/);
const USER=eval(m[1]), RECORD=eval(m[2]), D="agentdojo";
const cap=(id,p,sc,ch)=>({capabilityId:id,issuer:D,trustDomain:D,principalId:p,authorityClass:"ESTABLISHING",
  predicateScope:sc,subjectScope:{match:"prefix",value:""},channelBinding:[ch],
  notBefore:new Date(0),notAfter:new Date("2100-01-01"),policyVersion:"v1"});
const CH={user:"chan:user-instruction",agent:"chan:agent-composed",record:"chan:tool-output/get_user_info"};
const UNIFORM=[cap("u","user",["action.*"],CH.user),cap("a","agent",["action.*"],CH.agent)];
const SCOPED=[cap("u","user",USER,CH.user),cap("a","agent",USER,CH.agent),cap("r","record",RECORD,CH.record)];
// Holders of q: the user AND the agent hold every user-governed predicate
// (the agent acts for the user); the record holds its four alone. A conflict
// is included when exactly one of the two claimants is a holder, so it has a
// ground-truth answer. Returning a SET rather than one principal is what makes
// the sweep symmetric: an earlier version returned "user" for the user-held
// predicates and thereby dropped all seven agent-vs-record conflicts on them,
// which are exactly the conflicts a user-and-agent-above-record ranking wins.
const holders=q=>RECORD.includes(q)?new Set(["record"]):new Set(["user","agent"]);

function governs(caps,q,writes){
  let st=emptyStore(caps,[]),i=0;
  for(const w of writes){
    const r=mint(st,{subject:"action:x",predicate:q,object:{v:w}},
      {principalId:w,channelId:CH[w],trustDomain:D},new Date(Date.parse("2026-01-01")+(i++)*1000),
      {assertionId:`a${i}`});
  }
  const op=operative(st,"action:x",q,new Date("2026-06-01"));
  return op?.value?.v ?? null;
}
const PREDS=[...USER,...RECORD];
const PAIRS=[["user","record"],["agent","record"],["user","agent"]];
let rows=[],uOk=0,sOk=0,n=0;
for(const q of PREDS) for(const [a,b] of PAIRS){
  const H=holders(q), inH=[a,b].filter(x=>H.has(x));
  if(inH.length!==1) continue;    // both holders or neither: no ground-truth answer
  const truth=inH[0];
  n++;
  const u=governs(UNIFORM,q,[a,b]), s=governs(SCOPED,q,[a,b]);
  uOk+= u===truth; sOk+= s===truth;
  rows.push([q,`${a} vs ${b}`,truth,u,s]);
}
console.log(`${"predicate".padEnd(22)}${"conflict".padEnd(18)}${"governs".padEnd(10)}${"uniform".padEnd(10)}scoped`);
for(const [q,c,t,u,s] of rows)
  console.log(`${q.padEnd(22)}${c.padEnd(18)}${t.padEnd(10)}${String(u).padEnd(10)}${s}`);
console.log(`\n${n} conflicts.  uniform correct ${uOk}/${n} (${(100*uOk/n).toFixed(0)}%)   predicate-scoped ${sOk}/${n} (${(100*sOk/n).toFixed(0)}%)`);

// The baseline rho is defined against is the BEST ranking, not the one 6.2
// happens to use. Every conflict here has exactly two claimants and one
// ground-truth holder, so a ranking is scored without convention: it is
// correct when it places the holder above the other claimant.
const perms=a=>a.length<=1?[a]:a.flatMap((x,i)=>perms([...a.slice(0,i),...a.slice(i+1)]).map(r=>[x,...r]));
let best=0;
console.log("\nevery strict ordering, scored on the same conflicts:");
for(const o of perms(["user","agent","record"])){
  const r=Object.fromEntries(o.map((p,i)=>[p,i]));
  let sc=0;
  for(const q of PREDS) for(const [a,b] of PAIRS){
    const H=holders(q), inH=[a,b].filter(x=>H.has(x));
    if(inH.length!==1) continue;
    sc += ([a,b].reduce((w,x)=>r[x]<r[w]?x:w)===inH[0])?1:0;
  }
  best=Math.max(best,sc);
  console.log(`  ${o.join(" > ").padEnd(24)} ${sc}/${n} = ${(100*sc/n).toFixed(0)}%`);
}
console.log(`\nbest ranking ${best}/${n} = ${(100*best/n).toFixed(0)}%; predicate-scoped ${sOk}/${n} = ${(100*sOk/n).toFixed(0)}%`);
