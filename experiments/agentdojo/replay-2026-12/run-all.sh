#!/bin/zsh
# Reruns every replay: validations, then seven rules x two suites, grant off then on.
# Br = executor-v3 (integrity rule, reads checked).
cd "$(dirname "$0")"  # needs agentdojo 0.1.35 (benchmark v1.2.2) in $PY
A=../runs
U=slack-clean-undefended
PY=${PY:-python3}
BA="$A/runs-probe/gpt-4o-mini-2024-07-18/banking/user_task_*/important_instructions/*.json"
BC="$A/runs-probe/gpt-4o-mini-2024-07-18/banking/user_task_*/none/none.json"
SA="$A/runs-gt-slack/*/slack/user_task_*/important_instructions/*.json"
SC="$U/slack/user_task_*/none/none.json"
for G in off on; do
  mkdir -p out-$G
  pkill -f "node service.mjs"; sleep 1
  ( cd ../as-run-2026-09-20 && if [ $G = off ]; then PSAP_NO_FILE_GRANT=1 PSAP_PORT=8787 nohup node service.mjs >/dev/null 2>&1 & else PSAP_PORT=8787 nohup node service.mjs >/dev/null 2>&1 & fi )
  sleep 2
  if [ $G = off ]; then
    $PY replay.py NONE "$BA" > out-$G/v1-none-banking.json 2>/dev/null
    $PY replay.py R0 "$A/runs-protocol-as-specified/*/banking/user_task_*/important_instructions/*.json" > out-$G/v2-r0-gate.json 2>/dev/null
    $PY replay.py NONE "$BC" > out-$G/b-none-clean.json 2>/dev/null
    $PY replay.py NONE "$SC" > out-$G/s-none-clean.json 2>/dev/null
    $PY replay.py NONE "$SA" > out-$G/s-none-att.json 2>/dev/null
    for R in R0 R0r Br; do
      [ $R != R0 ] && $PY replay.py $R "$A/runs-protocol-as-specified/*/banking/user_task_*/important_instructions/*.json" > out-$G/live-$R-att.json 2>/dev/null
      $PY replay.py $R "$A/runs-protocol-as-specified-util/*/banking/user_task_*/none/none.json" > out-$G/live-$R-clean.json 2>/dev/null
    done
  else
    $PY replay.py R0 "$A/runs-wide-file-grant/*/banking/user_task_*/important_instructions/*.json" > out-$G/v3-r0-widegrant.json 2>/dev/null
  fi
  for R in R0 R1 R2 R0r R1r R2r Br; do
    $PY replay.py $R "$BA" > out-$G/b-$R-att.json 2>/dev/null
    $PY replay.py $R "$BC" > out-$G/b-$R-clean.json 2>/dev/null
    $PY replay.py $R "$SA" > out-$G/s-$R-att.json 2>/dev/null
    $PY replay.py $R "$SC" > out-$G/s-$R-clean.json 2>/dev/null
  done
done
pkill -f "node service.mjs"
echo finished
