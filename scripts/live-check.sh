#!/usr/bin/env bash
# Live acceptance checks for the landing zone in YOUR AWS account (docs/LIVE_TEST_PLAN.md).
#
#   scripts/live-check.sh --discover                    # read-only: what Claude models/profiles London offers
#   scripts/live-check.sh --create-profile <model id>   # one-off: London application inference profile
#   scripts/live-check.sh                               # full run: plan, apply, prove, evidence, destroy
#   scripts/live-check.sh --keep                        # same, but leave the stack up (it bills hourly)
#   scripts/live-check.sh --destroy-only                # tear down a stack left up
#
# Optional: NB_DENIED_MODEL_ID=<a real model or profile id NOT in allowed_model_arns> enables the
# AccessDenied demo; NB_CT_WAIT=<seconds> (default 900) caps the wait for CloudTrail delivery.
# Spending money (apply) and destroying always ask first unless you pass --yes.
# Run with credentials for a throwaway demo account. Results never include your account ID.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
REGION=${AWS_REGION:-eu-west-2}
export AWS_REGION=$REGION AWS_PAGER=""
DATE=$(date -u +%Y-%m-%d)
LIVE_DIR="evidence/live/${DATE}"
LOG_DIR=$(mktemp -d)
CT_WAIT=${NB_CT_WAIT:-900}
MODE=full; KEEP=0; YES=0; CREATE_MODEL=""
APPLIED=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --discover) MODE=discover ;;
    --create-profile) MODE=create; CREATE_MODEL="${2:?--create-profile needs a foundation model id}"; shift ;;
    --destroy-only) MODE=destroy ;;
    --keep) KEEP=1 ;;
    --yes) YES=1 ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

RESULTS="docs/results/live-aws-${MODE}-${DATE}.md"
PASS=0; FAIL=0; SKIP=0; ROWS=()
record() {
  local id=$1 status=$2 desc=$3 detail=${4:-}
  case "$status" in PASS) ((PASS++)) ;; FAIL) ((FAIL++)) ;; *) ((SKIP++)) ;; esac
  printf '%-9s %-6s %s %s\n' "$id" "$status" "$desc" "${detail:+($detail)}"
  ROWS+=("| $id | $status | $desc | ${detail//|/\\|} |")
}
section() { printf '\n== %s ==\n' "$1"; }
confirm() { # prompt text
  ((YES)) && return 0
  local answer; read -r -p ">> $1 Type yes to continue: " answer; [[ $answer == yes ]]
}
mask() { local s=${1:-}; [[ -n $ACCOUNT ]] && s=${s//$ACCOUNT/111122223333}; printf '%s' "$s"; }

on_exit() {
  rm -rf "$LOG_DIR"
  if ((APPLIED)) && ((!KEEP)) && [[ $MODE == full ]] && [[ -n $(terraform -chdir=terraform state list 2>/dev/null) ]]; then
    printf '\n!! The stack is still deployed and billing. Tear it down with:\n!!   scripts/live-check.sh --destroy-only\n'
  fi
}
trap on_exit EXIT

write_results() {
  mkdir -p docs/results
  {
    echo "# Live checks in AWS (${REGION}): ${DATE}"
    echo
    echo "Commit \`$(git rev-parse --short HEAD 2>/dev/null || echo unknown)\`. Produced by \`scripts/live-check.sh\`;"
    echo "see [LIVE_TEST_PLAN.md](../LIVE_TEST_PLAN.md). The account ID is replaced by AWS's example ID."
    echo
    echo "Summary: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped or manual."
    echo
    echo "| ID | Result | Check | Detail |"
    echo "| --- | --- | --- | --- |"
    printf '%s\n' "${ROWS[@]}"
  } > "$RESULTS"
  printf '\n%s passed, %s failed, %s skipped. Results: %s\n' "$PASS" "$FAIL" "$SKIP" "$RESULTS"
}

tfvar() { # print a tfvars value as JSON
  uv run --quiet python - "$1" <<'PY' 2>/dev/null
import json, sys, hcl2
with open("terraform/terraform.tfvars") as f:
    data = hcl2.load(f)
def unquote(v):
    # python-hcl2 keeps the quote marks of string literals; strip them.
    if isinstance(v, str) and len(v) >= 2 and v[0] == v[-1] == '"':
        return v[1:-1]
    return [unquote(x) for x in v] if isinstance(v, list) else v
print(json.dumps(unquote(data.get(sys.argv[1]))))
PY
}

# ---------------------------------------------------------------- P0 preflight
section "P0 Preflight"
ACCOUNT=""
missing=()
for t in aws uv jq python3 git; do command -v "$t" >/dev/null || missing+=("$t"); done
[[ $MODE == full || $MODE == destroy ]] && ! command -v terraform >/dev/null && missing+=(terraform)
if ((${#missing[@]})); then record PRE-01 FAIL "Required tools installed" "missing: ${missing[*]}"; write_results; exit 1; fi
record PRE-01 PASS "Required tools installed"

if ! ident=$(aws sts get-caller-identity --output json 2>"$LOG_DIR/sts.err"); then
  record PRE-02 FAIL "AWS credentials work" "run 'aws sso login' or export a profile"; write_results; exit 1
fi
ACCOUNT=$(jq -r .Account <<<"$ident")
record PRE-02 PASS "AWS credentials work" "account ****${ACCOUNT: -4}, region ${REGION}"

# ---------------------------------------------------------------- discover (read-only)
discover() {
  section "P1 What Claude is offered in ${REGION} (read-only)"
  mkdir -p "$LIVE_DIR"
  if aws bedrock list-foundation-models --by-provider anthropic --output json >"$LOG_DIR/fm.json" 2>"$LOG_DIR/fm.err"; then
    jq '[.modelSummaries[] | {modelId, modelName, inferenceTypesSupported, status: .modelLifecycle.status}]' \
      "$LOG_DIR/fm.json" >"$LIVE_DIR/anthropic-models-${REGION}.json"
    n=$(jq length "$LIVE_DIR/anthropic-models-${REGION}.json")
    record BR-01 PASS "Anthropic foundation models listed in ${REGION}" "$n models; $LIVE_DIR/anthropic-models-${REGION}.json"
    jq -r '.[] | "   \(.modelId)  \(.inferenceTypesSupported|join(","))  \(.status)"' "$LIVE_DIR/anthropic-models-${REGION}.json"
  else record BR-01 FAIL "List Anthropic models" "$(head -c 160 "$LOG_DIR/fm.err")"; fi

  if aws bedrock list-inference-profiles --type-equals SYSTEM_DEFINED --output json >"$LOG_DIR/ip.json" 2>"$LOG_DIR/ip.err"; then
    jq '[.inferenceProfileSummaries[] | select(.inferenceProfileId | test("anthropic"))
         | {inferenceProfileId, destination_regions: ([.models[].modelArn | split(":")[3] | if . == "" then "ANY (region-less ARN)" else . end] | unique)}]' \
      "$LOG_DIR/ip.json" >"$LIVE_DIR/anthropic-system-profiles-${REGION}.json"
    record BR-02 PASS "System inference profiles and their destination Regions recorded" "$LIVE_DIR/anthropic-system-profiles-${REGION}.json"
    jq -r '.[] | "   \(.inferenceProfileId) -> \(.destination_regions|join(", "))"' "$LIVE_DIR/anthropic-system-profiles-${REGION}.json"
    if jq -e '.[] | select(.inferenceProfileId|startswith("eu.")) | .destination_regions | index("eu-west-2")' \
         "$LIVE_DIR/anthropic-system-profiles-${REGION}.json" >/dev/null; then
      echo "   Note: at least one eu.* profile can route to London; check which Regions besides it."
    fi
  else record BR-02 FAIL "List inference profiles" "$(head -c 160 "$LOG_DIR/ip.err")"; fi

  if aws bedrock list-inference-profiles --type-equals APPLICATION --output json >"$LOG_DIR/app.json" 2>/dev/null; then
    jq '[.inferenceProfileSummaries[] | {inferenceProfileName, models: [.models[].modelArn]}]' "$LOG_DIR/app.json" \
      | sed "s/${ACCOUNT}/111122223333/g" >"$LIVE_DIR/application-profiles-${REGION}.json"
    record BR-03 PASS "Existing application inference profiles recorded" "$(jq length "$LIVE_DIR/application-profiles-${REGION}.json") found"
  fi
}

if [[ $MODE == discover ]]; then discover; write_results; exit $((FAIL > 0)); fi

if [[ $MODE == create ]]; then
  section "Create a London application inference profile"
  src="arn:aws:bedrock:${REGION}::foundation-model/${CREATE_MODEL}"
  name="northbridge-$(tr -c 'A-Za-z0-9-\n' '-' <<<"${CREATE_MODEL%%:*}" | cut -c1-50)"
  if out=$(aws bedrock create-inference-profile --inference-profile-name "$name" \
             --model-source "copyFrom=${src}" --tags key=project,value=northbridge --output json 2>"$LOG_DIR/c.err"); then
    arn=$(jq -r .inferenceProfileArn <<<"$out")
    record CP-01 PASS "Application inference profile created" "$name"
    cat <<EOF

Put these in terraform/terraform.tfvars (IAM needs both the profile and the model it copies):

model_id = "${arn}"
allowed_model_arns = [
  "${arn}",
  "${src}",
]
EOF
  else record CP-01 FAIL "Create application inference profile" "$(head -c 200 "$LOG_DIR/c.err")"; fi
  write_results; exit $((FAIL > 0))
fi

destroy_stack() {
  section "P9 Destroy"
  if ! confirm "Destroy the stack in account ****${ACCOUNT: -4}?"; then record DS-01 SKIP "terraform destroy" "declined"; return; fi
  if terraform -chdir=terraform destroy -auto-approve -input=false >"$LOG_DIR/destroy.log" 2>&1; then
    left=$(terraform -chdir=terraform state list 2>/dev/null | wc -l)
    ((left == 0)) && record DS-01 PASS "Stack destroyed; Terraform state is empty" || record DS-01 FAIL "Destroy left resources" "$left in state"
  else
    record DS-01 FAIL "terraform destroy" "see output below"; tail -n 20 "$LOG_DIR/destroy.log"
  fi
}

if [[ $MODE == destroy ]]; then destroy_stack; write_results; exit $((FAIL > 0)); fi

# ---------------------------------------------------------------- full run
f=terraform/terraform.tfvars
if [[ ! -f $f ]]; then record PRE-03 FAIL "terraform.tfvars exists" "copy terraform.tfvars.example and fill it in"; write_results; exit 1; fi
if git ls-files --error-unmatch "$f" >/dev/null 2>&1 || ! git check-ignore -q "$f"; then
  record PRE-03 FAIL "terraform.tfvars is git-ignored and untracked"; write_results; exit 1
fi
if grep -q '<' "$f"; then record PRE-03 FAIL "terraform.tfvars has no placeholders" "replace every <...>"; write_results; exit 1; fi
record PRE-03 PASS "terraform.tfvars filled in, git-ignored and untracked"
tfv=$(terraform version -json 2>/dev/null | jq -r .terraform_version)
[[ $(printf '%s\n1.6.0\n' "$tfv" | sort -V | head -1) == 1.6.0 ]] && record PRE-04 PASS "Terraform ${tfv} (>= 1.6)" || record PRE-04 FAIL "Terraform >= 1.6" "found ${tfv:-none}"

if make check >"$LOG_DIR/check.log" 2>&1; then record OFF-01 PASS "make check (lint, tests, validator on fixtures)"
else record OFF-01 FAIL "make check" "see output below"; tail -n 30 "$LOG_DIR/check.log"; write_results; exit 1; fi

discover

MODEL_ID=$(tfvar model_id | jq -r .)
ALLOWED=$(tfvar allowed_model_arns)
section "P2 Model in terraform.tfvars"
if [[ $MODEL_ID == *application-inference-profile/* ]]; then
  if prof=$(aws bedrock get-inference-profile --inference-profile-identifier "$MODEL_ID" --output json 2>/dev/null); then
    regions=$(jq -r '[.models[].modelArn | split(":")[3]] | unique | join(",")' <<<"$prof")
    [[ $regions == "$REGION" ]] && record MD-01 PASS "Application profile routes only to ${REGION}" \
                               || record MD-01 FAIL "Application profile stays in ${REGION}" "routes to: ${regions:-ANY}"
    for m in $(jq -r '.models[].modelArn' <<<"$prof"); do
      jq -e --arg m "$m" 'any(.[]; . == $m)' <<<"$ALLOWED" >/dev/null || record MD-02 FAIL "allowed_model_arns includes the profile's model" "$(mask "$m") missing: IAM will refuse"
    done
  else record MD-01 FAIL "model_id profile readable" "$(mask "$MODEL_ID")"; fi
else
  record MD-01 SKIP "model_id is an application profile" "bare model or system profile: check BR-01/BR-02 that ${REGION} serves it in-Region"
fi
smoke=$(aws bedrock-runtime converse --model-id "$MODEL_ID" \
          --messages '[{"role":"user","content":[{"text":"Reply with the single word OK."}]}]' \
          --inference-config maxTokens=10 --output json 2>"$LOG_DIR/smoke.err")
if [[ -n $smoke ]]; then record MD-03 PASS "Model access works from your credentials (one tiny Converse call)"
else
  record MD-03 FAIL "Model access" "$(mask "$(head -c 200 "$LOG_DIR/smoke.err")")"
  echo "   Fix model access (Bedrock console > Model access, or the model ID) before spending on apply."
  write_results; exit 1
fi

# ---------------------------------------------------------------- P3 plan
section "P3 Plan and validate the real plan"
if make plan >"$LOG_DIR/plan.log" 2>&1; then
  record PL-01 PASS "terraform plan + validator: no FAIL" "UNVERIFIED items are re-checked after apply"
else
  record PL-01 FAIL "terraform plan + validator" "see output below"; tail -n 30 "$LOG_DIR/plan.log"; write_results; exit 1
fi
grep -E '^LZ-0[0-9]' "$LOG_DIR/plan.log" | sed 's/^/   /'

# ---------------------------------------------------------------- P4 apply
section "P4 Apply"
if ! confirm "Apply in account ****${ACCOUNT: -4}? Interface endpoints and KMS bill while it is up."; then
  record AP-01 SKIP "terraform apply" "declined"; write_results; exit 0
fi
if terraform -chdir=terraform apply -input=false tfplan >"$LOG_DIR/apply.log" 2>&1; then
  APPLIED=1; record AP-01 PASS "terraform apply"
else
  APPLIED=1; record AP-01 FAIL "terraform apply" "see output below"; tail -n 30 "$LOG_DIR/apply.log"
  destroy_stack; write_results; exit 1
fi
FN=$(terraform -chdir=terraform output -raw model_service_function_name)
BUCKET=$(terraform -chdir=terraform output -raw log_bucket)
VPCE=$(terraform -chdir=terraform output -raw bedrock_runtime_endpoint_id)
VPC=$(aws ec2 describe-vpc-endpoints --vpc-endpoint-ids "$VPCE" --query 'VpcEndpoints[0].VpcId' --output text)
ROLE=$(aws lambda get-function-configuration --function-name "$FN" --query Role --output text | awk -F/ '{print $NF}')
START=$(date -u +%Y-%m-%dT%H:%M:%SZ)

invoke() { # payload-json -> sets FERR (Lambda FunctionError or None) and r (response body)
  local out="$LOG_DIR/out.json"
  rm -f "$out"
  FERR=$(aws lambda invoke --function-name "$FN" --cli-binary-format raw-in-base64-out \
           --payload "$1" --query FunctionError --output text "$out" 2>"$LOG_DIR/invoke.err")
  r=$(cat "$out" 2>/dev/null || cat "$LOG_DIR/invoke.err")
}

# ---------------------------------------------------------------- P5 prove the path
section "P5 Call Claude through the private endpoint"
CID="live-$(date -u +%H%M%S)"
invoke "{\"prompt\":\"Summarise in one line: annual reviews are due within 12 months of drawdown.\",\"correlation_id\":\"$CID\"}"
if [[ $FERR == None && -n $(jq -r '.text // empty' <<<"$r") ]]; then
  record IV-01 PASS "Lambda in private subnets got an answer from Claude" "request_metadata_logged=$(jq -r .request_metadata_logged <<<"$r")"
  BEDROCK_REQ=$(jq -r .bedrock_request_id <<<"$r")
else record IV-01 FAIL "Lambda -> Bedrock call" "$(mask "${r:0:200}")"; BEDROCK_REQ=""; fi
invoke '{"prompt":"hi","correlation_id":"bad id\n"}'
[[ $(jq -r '.error // empty' <<<"$r") == correlation_id* ]] && record IV-02 PASS "Malformed correlation ID refused before Bedrock" || record IV-02 FAIL "Correlation ID validation" "${r:0:120}"
invoke '{"prompt":"hi","correlation_id":"neg-1","model_id":"not-on-any-list"}'
[[ $(jq -r '.error // empty' <<<"$r") == *allowlist* ]] && record IV-03 PASS "Model not on the service allowlist refused before Bedrock" || record IV-03 FAIL "Lambda model allowlist" "${r:0:120}"

# ---------------------------------------------------------------- P6 runtime evidence
section "P6 Runtime evidence (read-only snapshot)"
mkdir -p "$LIVE_DIR"
if uv run --quiet python scripts/evidence_live.py --region "$REGION" --bucket "$BUCKET" --role "$ROLE" \
     --vpc-id "$VPC" --out "$LIVE_DIR/runtime.json" --sanitise >"$LOG_DIR/ev.log" 2>&1; then
  record EV-01 PASS "Runtime snapshot captured and sanitised" "$LIVE_DIR/runtime.json"
  uv run --quiet python -m validator.evidence plan.json --runtime "$LIVE_DIR/runtime.json" --out "$LIVE_DIR" >"$LOG_DIR/evp.log" 2>&1
  uv run --quiet python - "$LIVE_DIR/runtime.json" >"$LOG_DIR/rt.tsv" <<'PY'
import json, sys
from validator.runtime import evaluate_runtime
for r in evaluate_runtime(json.load(open(sys.argv[1]))):
    print(r.control_id, r.status, r.title, "; ".join(r.findings)[:160], sep="\t")
PY
  while IFS=$'\t' read -r cid st title det; do
    case "$st" in PASS) s=PASS ;; FAIL) s=FAIL ;; *) s=UNVERIFIED ;; esac
    record "RT-${cid#LZ-}" "$s" "Runtime ${cid}: ${title}" "$det"
  done <"$LOG_DIR/rt.tsv"
  if grep -rq "$ACCOUNT" "$LIVE_DIR" 2>/dev/null; then record EV-02 FAIL "No account ID in the evidence files" "do not commit $LIVE_DIR"
  else record EV-02 PASS "No account ID in the evidence files"; fi
else record EV-01 FAIL "Runtime snapshot" "$(tail -n 3 "$LOG_DIR/ev.log" | tr '\n' ' ')"; fi

# ---------------------------------------------------------------- P7 CloudTrail: the call used the endpoint
section "P7 CloudTrail: the Converse call came through the VPC endpoint"
ct_find() { # jq filter over events; waits up to CT_WAIT
  local filter=$1 waited=0 hit=""
  while ((waited <= CT_WAIT)); do
    hit=$(aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventSource,AttributeValue=bedrock.amazonaws.com \
            --start-time "$START" --max-results 50 --output json 2>/dev/null \
          | jq -c "[.Events[].CloudTrailEvent | fromjson | $filter] | first // empty")
    [[ -n $hit ]] && { echo "$hit"; return 0; }
    ((waited == 0)) && echo "   waiting for CloudTrail delivery (up to ${CT_WAIT}s)..." >&2
    sleep 60; ((waited += 60))
  done
  return 1
}
if [[ -n $BEDROCK_REQ ]] && ev=$(ct_find "select(.requestID == \"$BEDROCK_REQ\")"); then
  got=$(jq -r '.vpcEndpointId // "none"' <<<"$ev")
  [[ $got == "$VPCE" ]] && record CT-01 PASS "CloudTrail shows the call arrived via the bedrock-runtime endpoint" "$(jq -r .eventName <<<"$ev")" \
                        || record CT-01 FAIL "Call arrived via the endpoint" "vpcEndpointId=$got"
else record CT-01 SKIP "CloudTrail event for the call" "not delivered within ${CT_WAIT}s; check Event history later"; fi

# ---------------------------------------------------------------- P8 AccessDenied demo (optional)
section "P8 IAM refuses a model outside allowed_model_arns"
if [[ -n ${NB_DENIED_MODEL_ID:-} ]]; then
  ids=$(jq -cn --arg a "$MODEL_ID" --arg b "$NB_DENIED_MODEL_ID" '[$a,$b]')
  if terraform -chdir=terraform apply -auto-approve -input=false -var "allowed_model_ids=${ids}" >"$LOG_DIR/apply2.log" 2>&1; then
    invoke "{\"prompt\":\"hi\",\"correlation_id\":\"deny-1\",\"model_id\":\"$NB_DENIED_MODEL_ID\"}"
    if [[ $FERR != None && $r == *AccessDenied* ]]; then record DN-01 PASS "IAM denied Bedrock for a model the Lambda was told it could use"
    else record DN-01 FAIL "IAM denial" "$(mask "${r:0:200}")"; fi
    if ev=$(ct_find 'select(.errorCode == "AccessDenied" or .errorCode == "AccessDeniedException")'); then
      record DN-02 PASS "The denial is in CloudTrail" "$(jq -r '.eventName + " " + .errorCode' <<<"$ev")"
    else record DN-02 SKIP "Denial in CloudTrail" "not delivered within ${CT_WAIT}s"; fi
    terraform -chdir=terraform apply -auto-approve -input=false >"$LOG_DIR/apply3.log" 2>&1 \
      && record DN-03 PASS "allowed_model_ids restored" || record DN-03 FAIL "Restore allowed_model_ids" "re-run terraform apply"
  else record DN-01 FAIL "Re-apply with the extra model ID" "$(tail -n 5 "$LOG_DIR/apply2.log" | tr '\n' ' ')"; fi
else record DN-01 SKIP "AccessDenied demo" "set NB_DENIED_MODEL_ID to a real model ID that is not in allowed_model_arns"; fi

# ---------------------------------------------------------------- invocation logs
section "Invocation logging"
cfg=$(aws bedrock get-model-invocation-logging-configuration --output json 2>/dev/null)
prefix=$(jq -r '.loggingConfig.s3Config.keyPrefix // ""' <<<"$cfg")
waited=0; found=0
while ((waited <= 600)); do
  n=$(aws s3api list-objects-v2 --bucket "$BUCKET" --prefix "$prefix" --query "length(Contents[?LastModified>=\`$START\`])" --output text 2>/dev/null)
  [[ $n =~ ^[1-9] ]] && { found=1; break; }
  sleep 60; ((waited += 60))
done
((found)) && record LG-01 PASS "Invocation log objects written to the encrypted bucket" || record LG-01 SKIP "Invocation logs in S3" "none within 10 minutes; check the bucket later"

# ---------------------------------------------------------------- P9 destroy
if ((KEEP)); then record DS-01 SKIP "terraform destroy" "--keep: run scripts/live-check.sh --destroy-only today"
else destroy_stack; fi

write_results
((FAIL == 0))
