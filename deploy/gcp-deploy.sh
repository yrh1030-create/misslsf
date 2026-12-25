#!/usr/bin/env bash
# ==============================================================================
# misslsf Self-Hosted Cloud Control Plane 鈥?Auditable Google Cloud Deploy Script
# ------------------------------------------------------------------------------
# Run in your own Google Cloud Shell. Contains ZERO developer credentials,
# project IDs, billing IDs, or hardcoded endpoints.
#
# Subcommands:
#   deploy      Show resources/permissions/costs, confirm, and deploy Cloud Run
#   update      Incremental upgrade (preserves existing data, env vars & secrets
#               + automatically creates/verifies Firestore composite indexes)
#   fix-indexes Incremental Firestore composite index repair (NEVER clears data)
#   pair        Mint a new 5-minute single-use device pairing code (+ QR)
#   grant-vm    Grant per-instance start/stop permission to ONE specific VM
#   revoke-vm   Revoke per-instance start/stop permission from ONE specific VM
#   doctor      Check health, Firestore indexes, scheduler heartbeat, and IAM
#   uninstall   Remove ONLY misslsf control resources (NEVER touches your VMs!)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
INDEXES_FILE="${SCRIPT_DIR}/firestore.indexes.json"
if [[ ! -f "${INDEXES_FILE}" && -f "${REPO_ROOT}/firestore.indexes.json" ]]; then
  INDEXES_FILE="${REPO_ROOT}/firestore.indexes.json"
fi

SERVICE_NAME="${MISSLSF_SERVICE_NAME:-misslsf-control}"
REGION="${MISSLSF_REGION:-us-west1}"
FIRESTORE_LOCATION="${MISSLSF_FIRESTORE_LOCATION:-nam5}"
SCHEDULER_JOB="${MISSLSF_SCHEDULER_JOB:-misslsf-minute-tick}"
CONTROL_SA_NAME="misslsf-control-sa"
SCHEDULER_SA_NAME="misslsf-scheduler-sa"
JWT_SECRET_NAME="misslsf-jwt-signing-key"
SMTP_SECRET_NAME="misslsf-smtp-app-password"
VIEWER_ROLE_ID="misslsf.viewer"
POWER_ROLE_ID="misslsf.instancePower"
AR_REPO="misslsf"

PROJECT_ID="${MISSLSF_PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"

die() { echo "[ERROR] $*" >&2; exit 1; }
info() { echo "[misslsf] $*"; }

require_project() {
  if [[ -z "${PROJECT_ID}" || "${PROJECT_ID}" == "(unset)" ]]; then
    die "鏈娴嬪埌褰撳墠 GCP 椤圭洰锛岃鍏堟墽琛? gcloud config set project <浣犵殑椤圭洰ID> 鎴栦紶鍏?MISSLSF_PROJECT_ID"
  fi
}

control_sa_email() { echo "${CONTROL_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"; }
scheduler_sa_email() { echo "${SCHEDULER_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"; }

print_plan_and_confirm() {
  cat <<EOF

================ misslsf 鑷墭绠℃帶鍒舵湇鍔￠儴缃查瑙?================
鐩爣椤圭洰 (Project ID): ${PROJECT_ID}
Cloud Run 鍖哄煙       : ${REGION}
Firestore 浣嶇疆       : ${FIRESTORE_LOCATION} (鏀寔鍏嶈垂灞傛帹鑽?nam5 / us-west1 / us-central1)
鏈嶅姟鍚嶇О             : ${SERVICE_NAME}
瀹氭椂浠诲姟             : ${SCHEDULER_JOB} (1 涓换鍔★紝姣忓垎閽?OIDC 宸℃锛屾湀绾?43,200 娆?

銆愭嫙鍒涘缓鐨勪簯璧勬簮銆?  1. Artifact Registry 浠撳簱: ${AR_REPO} (Go distroless 闀滃儚 ~20 MB)
  2. Firestore Native 鏁版嵁搴撳強蹇呴渶澶嶅悎绱㈠紩 (usage_buckets / node_agents)
  3. 涓や釜鏈€灏忔潈闄愭湇鍔¤处鍙?
     - $(control_sa_email)  (浠呮巿浜堥」鐩彧璇荤洃鎺ц鑹?${VIEWER_ROLE_ID} + Firestore 璇诲啓)
     - $(scheduler_sa_email) (浠呯敤浜?Cloud Scheduler OIDC 瑙﹀彂宸℃)
  4. Secret Manager 瀵嗛挜: ${JWT_SECRET_NAME} (鍙€?${SMTP_SECRET_NAME} 瀛樻斁 Gmail 搴旂敤涓撶敤瀵嗙爜)
  5. Cloud Run 鏈嶅姟: ${SERVICE_NAME} (绌洪棽鍙缉瀹硅嚦 0)
  6. Cloud Scheduler 瀹氭椂浠诲姟: ${SCHEDULER_JOB}

銆愭潈闄愪笌瀹夊叏杈圭晫銆?  - 缁濅笉璇锋眰 Owner銆丒ditor 鎴栭」鐩骇 Compute Admin 鏉冮檺銆?  - 榛樿浠呭叿澶囩洃鎺у彧璇绘潈闄愶紱鐢垫簮鍚仠闇€鎮ㄥ湪閮ㄧ讲鍚庣敤 grant-vm 閫愬彴鎺堟潈銆?  - 缁濅笉淇敼銆侀噸鍚垨鍒犻櫎鎮ㄧ幇鏈夌殑 VPN 鏈嶅姟鍣ㄣ€佺鐩樸€侀槻鐏鎴栭潤鎬?IP銆?
銆愭綔鍦ㄨ垂鐢ㄨ鏄?(2 鍙拌妭鐐瑰父瑙勫満鏅?銆?  - Cloud Scheduler (1/3 鍏嶈垂浠诲姟)銆丆loud Monitoring (~4.3涓?100涓囧厤璐硅皟鐢?銆?    Cloud Run (~20MB 闀滃儚浣庤€楁椂)銆丗irestore (鍒嗘《鍐欏叆绾?5鍗?2涓囨棩鍏嶈垂鍐? 閫氬父钀藉叆鍏嶈垂灞傘€?  - 鑻ヤ娇鐢ㄩ潪鍏嶈垂灞傚尯鍩熴€佽秴鍑?Artifact Registry 0.5 GB 鎴?Secret Manager 6 涓椿璺冪増鏈€?    鎴栧惎鐢ㄩ珮棰戞棩蹇?璺ㄥ尯娴侀噺锛孏CP 鍙兘浜х敓灏戦噺璐圭敤锛沄M 鍋滄満鍚庣鐩樹笌淇濈暀 IP 浠嶆寜 GCP 鏍囧噯璁¤垂銆?================================================================
EOF
  read -r -p "纭涓婅堪椤圭洰銆佽祫婧愩€佹潈闄愪笌璐圭敤璇存槑骞剁户缁儴缃诧紵[y/N] " ans
  [[ "${ans}" == "y" || "${ans}" == "Y" ]] || die "鐢ㄦ埛宸插彇娑堥儴缃层€?
}

ensure_apis() {
  info "鍚敤鎵€闇€ Google Cloud APIs..."
  gcloud services enable \
    run.googleapis.com \
    cloudbuild.googleapis.com \
    artifactregistry.googleapis.com \
    cloudscheduler.googleapis.com \
    firestore.googleapis.com \
    secretmanager.googleapis.com \
    monitoring.googleapis.com \
    compute.googleapis.com \
    iam.googleapis.com \
    iamcredentials.googleapis.com \
    --project="${PROJECT_ID}"
}

ensure_roles_and_sas() {
  info "鍒涘缓/鍚屾鏈€灏忚嚜瀹氫箟 IAM 瑙掕壊 (${VIEWER_ROLE_ID}, ${POWER_ROLE_ID})..."
  if gcloud iam roles describe "${VIEWER_ROLE_ID}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud iam roles update "${VIEWER_ROLE_ID}" --project="${PROJECT_ID}" --file="${SCRIPT_DIR}/iam/role-viewer.yaml" --quiet
  else
    gcloud iam roles create "${VIEWER_ROLE_ID}" --project="${PROJECT_ID}" --file="${SCRIPT_DIR}/iam/role-viewer.yaml" --quiet
  fi

  if gcloud iam roles describe "${POWER_ROLE_ID}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud iam roles update "${POWER_ROLE_ID}" --project="${PROJECT_ID}" --file="${SCRIPT_DIR}/iam/role-instance-power.yaml" --quiet
  else
    gcloud iam roles create "${POWER_ROLE_ID}" --project="${PROJECT_ID}" --file="${SCRIPT_DIR}/iam/role-instance-power.yaml" --quiet
  fi

  for sa in "${CONTROL_SA_NAME}" "${SCHEDULER_SA_NAME}"; do
    if ! gcloud iam service-accounts describe "${sa}@${PROJECT_ID}.iam.gserviceaccount.com" --project="${PROJECT_ID}" >/dev/null 2>&1; then
      gcloud iam service-accounts create "${sa}" --display-name="misslsf ${sa}" --project="${PROJECT_ID}"
    fi
  done

  info "涓烘帶鍒舵湇鍔¤处鍙锋巿浜堟渶灏忓彧璇昏鑹蹭笌 Firestore 璁块棶鏉?.."
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:$(control_sa_email)" \
    --role="projects/${PROJECT_ID}/roles/${VIEWER_ROLE_ID}" --quiet >/dev/null
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:$(control_sa_email)" \
    --role="roles/datastore.user" --quiet >/dev/null

  CURRENT_USER="$(gcloud config get-value account 2>/dev/null || true)"
  if [[ -n "${CURRENT_USER}" && "${CURRENT_USER}" != "(unset)" ]]; then
    gcloud iam service-accounts add-iam-policy-binding "$(scheduler_sa_email)" \
      --member="user:${CURRENT_USER}" \
      --role="roles/iam.serviceAccountTokenCreator" \
      --project="${PROJECT_ID}" --quiet >/dev/null || true
  fi
}

ensure_firestore() {
  if ! gcloud firestore databases describe --database="(default)" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    info "鍒濆鍖?Firestore Native 鏁版嵁搴?(${FIRESTORE_LOCATION})..."
    gcloud firestore databases create --database="(default)" --location="${FIRESTORE_LOCATION}" --type=firestore-native --project="${PROJECT_ID}"
  else
    info "Firestore (default) 鏁版嵁搴撳凡瀛樺湪锛岃烦杩囧垱寤猴紙淇濈暀鍏ㄩ儴鏃㈡湁鏁版嵁锛夈€?
  fi
}

ensure_firestore_indexes() {
  [[ -f "${INDEXES_FILE}" ]] || die "鏈壘鍒扮储寮曢厤缃枃浠? ${INDEXES_FILE}"
  info "妫€鏌ュ苟澧為噺琛ラ綈 Firestore 澶嶅悎绱㈠紩锛堢粷涓嶆竻绌烘垨淇敼浠讳綍宸叉湁鏁版嵁锛?.."
  python3 - "${INDEXES_FILE}" "${PROJECT_ID}" <<'PYEOF'
import json, subprocess, sys, time

indexes_file, project_id = sys.argv[1], sys.argv[2]
with open(indexes_file, "r", encoding="utf-8") as f:
    desired = json.load(f).get("indexes", [])

def list_existing():
    out = subprocess.check_output([
        "gcloud", "firestore", "indexes", "composite", "list",
        "--database=(default)", f"--project={project_id}", "--format=json"
    ], stderr=subprocess.STDOUT)
    return json.loads(out.decode("utf-8") or "[]")

def signature_from_desired(idx):
    cg = idx["collectionGroup"]
    scope = idx.get("queryScope", "COLLECTION").upper()
    fields = tuple((fd["fieldPath"], fd.get("order", "ASCENDING").upper()) for fd in idx["fields"])
    return (cg, scope, fields)

def signature_from_existing(idx):
    name = idx.get("name", "")
    cg = ""
    parts = name.split("/")
    if "collectionGroups" in parts:
        i = parts.index("collectionGroups")
        if i + 1 < len(parts):
            cg = parts[i + 1]
    scope = idx.get("queryScope", "COLLECTION").upper()
    # Firestore automatically appends __name__ at the end of composite indexes; strip it when matching
    raw_fields = [fd for fd in idx.get("fields", []) if fd.get("fieldPath") != "__name__"]
    fields = tuple((fd["fieldPath"], fd.get("order", "ASCENDING").upper()) for fd in raw_fields)
    return (cg, scope, fields)

existing_map = {signature_from_existing(x): x.get("state", "UNKNOWN") for x in list_existing()}

created_any = False
for idx in desired:
    sig = signature_from_desired(idx)
    cg, scope, fields = sig
    desc = f"{cg} ({', '.join(f'{k}:{v}' for k, v in fields)})"
    state = existing_map.get(sig)
    if state == "READY":
        print(f"[misslsf]   [READY]    {desc}")
        continue
    if state == "CREATING":
        print(f"[misslsf]   [CREATING] {desc} (宸插湪鍚庡彴鏋勫缓)")
        created_any = True
        continue

    print(f"[misslsf]   [CREATE]   姝ｅ湪澧為噺鍒涘缓澶嶅悎绱㈠紩: {desc}")
    cmd = [
        "gcloud", "firestore", "indexes", "composite", "create",
        "--database=(default)",
        f"--project={project_id}",
        f"--collection-group={cg}",
        f"--query-scope={scope.lower()}",
        "--async",
        "--quiet",
    ]
    for fp, order in fields:
        cmd.append(f"--field-config=field-path={fp},order={order.lower()}")
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if "ALREADY_EXISTS" in combined or "already exists" in combined.lower():
            print(f"[misslsf]   [EXISTS]   {desc}")
        else:
            print(f"[ERROR] 鍒涘缓绱㈠紩澶辫触 {desc}:\n{combined}", file=sys.stderr)
            sys.exit(1)
    else:
        created_any = True

# Poll until all declared indexes reach READY (max 180 seconds)
deadline = time.time() + 180
while True:
    existing_map = {signature_from_existing(x): x.get("state", "UNKNOWN") for x in list_existing()}
    pending = []
    for idx in desired:
        sig = signature_from_desired(idx)
        st = existing_map.get(sig, "MISSING")
        if st != "READY":
            pending.append((sig[0], st))
    if not pending:
        print("[misslsf] 鍏ㄩ儴 Firestore 澶嶅悎绱㈠紩宸插氨缁?(READY)銆?)
        break
    if time.time() >= deadline:
        print(f"[WARN] 浠ヤ笅绱㈠紩浠嶅湪鍚庡彴鏋勫缓涓紙鏃犻渶閲嶈窇锛岀◢鍊欑墖鍒诲嵆鍙氨缁級: {pending}")
        break
    if created_any:
        print(f"[misslsf] 绛夊緟 Firestore 澶嶅悎绱㈠紩鏋勫缓灏辩华: {pending} ...")
    time.sleep(5)
PYEOF
}

ensure_secrets() {
  if ! gcloud secrets describe "${JWT_SECRET_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    info "鐢熸垚闅忔満 256-bit JWT 绛惧悕瀵嗛挜骞跺瓨鍏?Secret Manager..."
    gcloud secrets create "${JWT_SECRET_NAME}" --replication-policy="automatic" --project="${PROJECT_ID}"
    openssl rand -hex 32 | tr -d '\n' | gcloud secrets versions add "${JWT_SECRET_NAME}" --data-file=- --project="${PROJECT_ID}"
  fi
  gcloud secrets add-iam-policy-binding "${JWT_SECRET_NAME}" \
    --member="serviceAccount:$(control_sa_email)" \
    --role="roles/secretmanager.secretAccessor" --project="${PROJECT_ID}" --quiet >/dev/null

  echo ""
  read -r -p "鏄惁鐜板湪閰嶇疆 Gmail 閭鍛婅閫氱煡锛堝彲绋嶅悗鍦?Android App 鍐呴厤缃級锛焄y/N] " cfg_mail
  SMTP_ENV_ARGS=""
  SMTP_SECRET_ARGS=""
  if [[ "${cfg_mail}" == "y" || "${cfg_mail}" == "Y" ]]; then
    read -r -p "璇疯緭鍏ュ彂浠?Gmail 鍦板潃 (渚嬪 yourname@gmail.com): " gmail_user
    read -r -p "璇疯緭鍏ユ敹浠堕偖绠卞湴鍧€ (鍥炶溅榛樿鍚屽彂浠堕偖绠?: " alert_to
    alert_to="${alert_to:-${gmail_user}}"
    read -r -s -p "璇疯緭鍏?Google 16 浣嶅簲鐢ㄤ笓鐢ㄥ瘑鐮?(杈撳叆涓嶅彲瑙?: " gmail_pass
    echo ""
    if ! gcloud secrets describe "${SMTP_SECRET_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
      gcloud secrets create "${SMTP_SECRET_NAME}" --replication-policy="automatic" --project="${PROJECT_ID}"
    fi
    printf '%s' "${gmail_pass}" | gcloud secrets versions add "${SMTP_SECRET_NAME}" --data-file=- --project="${PROJECT_ID}"
    gcloud secrets add-iam-policy-binding "${SMTP_SECRET_NAME}" \
      --member="serviceAccount:$(control_sa_email)" \
      --role="roles/secretmanager.secretAccessor" --project="${PROJECT_ID}" --quiet >/dev/null
    SMTP_ENV_ARGS=",MISSLSF_SMTP_USERNAME=${gmail_user},MISSLSF_ALERT_EMAIL=${alert_to},MISSLSF_SMTP_HOST=smtp.gmail.com,MISSLSF_SMTP_PORT=587"
    SMTP_SECRET_ARGS=",MISSLSF_SMTP_PASSWORD=${SMTP_SECRET_NAME}:latest"
  fi
}

build_and_push_image() {
  if ! gcloud artifacts repositories describe "${AR_REPO}" --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    info "鍒涘缓 Artifact Registry 浠撳簱 ${AR_REPO}..."
    gcloud artifacts repositories create "${AR_REPO}" --repository-format=docker --location="${REGION}" --project="${PROJECT_ID}"
  fi

  IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}:latest"
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    info "浣跨敤鏈湴 Docker 鏋勫缓骞舵帹閫佽交閲?Go 闀滃儚: ${IMAGE}"
    gcloud auth configure-docker "${REGION}-docker.pkg.dev" --quiet
    docker build -f "${REPO_ROOT}/control-plane/Dockerfile" -t "${IMAGE}" "${REPO_ROOT}"
    docker push "${IMAGE}"
  else
    info "浣跨敤 Cloud Build 鏋勫缓杞婚噺 Go 瀹瑰櫒闀滃儚: ${IMAGE}"
    TMP_CB="$(mktemp /tmp/misslsf-cloudbuild-XXXXXX.yaml)"
    cat >"${TMP_CB}" <<EOF
steps:
  - name: 'gcr.io/cloud-builders/docker'
    args: ['build', '-f', 'control-plane/Dockerfile', '-t', '${IMAGE}', '.']
images:
  - '${IMAGE}'
EOF
    gcloud builds submit "${REPO_ROOT}" \
      --config="${TMP_CB}" \
      --project="${PROJECT_ID}"
    rm -f "${TMP_CB}"
  fi
}

deploy_cloudrun_initial() {
  build_and_push_image
  info "棣栨閮ㄧ讲 Cloud Run 鏈嶅姟 ${SERVICE_NAME}..."
  gcloud run deploy "${SERVICE_NAME}" \
    --image="${IMAGE}" \
    --region="${REGION}" \
    --project="${PROJECT_ID}" \
    --service-account="$(control_sa_email)" \
    --allow-unauthenticated \
    --min-instances=0 \
    --max-instances=3 \
    --memory=256Mi \
    --cpu=1 \
    --set-env-vars="MISSLSF_GCP_PROJECT=${PROJECT_ID},MISSLSF_PROVIDER=gcp,MISSLSF_STORE=firestore,MISSLSF_SCHEDULER_SA_EMAIL=$(scheduler_sa_email)${SMTP_ENV_ARGS:-}" \
    --set-secrets="MISSLSF_JWT_SIGNING_KEY=${JWT_SECRET_NAME}:latest${SMTP_SECRET_ARGS:-}" \
    --quiet

  SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(status.url)')"
  gcloud run services update "${SERVICE_NAME}" \
    --region="${REGION}" \
    --project="${PROJECT_ID}" \
    --update-env-vars="MISSLSF_PUBLIC_URL=${SERVICE_URL}" \
    --quiet >/dev/null
  info "Cloud Run 宸插氨缁? ${SERVICE_URL}"
}

deploy_cloudrun_incremental_update() {
  build_and_push_image
  info "澧為噺鏇存柊 Cloud Run 鏈嶅姟 ${SERVICE_NAME}锛堝畬鏁翠繚鐣欏凡鏈夌幆澧冨彉閲忋€丟mail 瀵嗛挜涓?Firestore 鏁版嵁锛?.."
  gcloud run deploy "${SERVICE_NAME}" \
    --image="${IMAGE}" \
    --region="${REGION}" \
    --project="${PROJECT_ID}" \
    --quiet

  SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(status.url)')"
  gcloud run services update "${SERVICE_NAME}" \
    --region="${REGION}" \
    --project="${PROJECT_ID}" \
    --update-env-vars="MISSLSF_PUBLIC_URL=${SERVICE_URL}" \
    --quiet >/dev/null
  info "Cloud Run 澧為噺鍗囩骇瀹屾垚: ${SERVICE_URL}"
}

ensure_scheduler() {
  SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(status.url)')"
  info "閰嶇疆姣忓垎閽?Cloud Scheduler OIDC 宸℃浠诲姟 (${SCHEDULER_JOB})..."
  if gcloud scheduler jobs describe "${SCHEDULER_JOB}" --location="${REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud scheduler jobs update http "${SCHEDULER_JOB}" \
      --location="${REGION}" \
      --project="${PROJECT_ID}" \
      --schedule="* * * * *" \
      --uri="${SERVICE_URL}/internal/v1/cron/tick" \
      --http-method=POST \
      --oidc-service-account-email="$(scheduler_sa_email)" \
      --oidc-token-audience="${SERVICE_URL}" \
      --quiet
  else
    gcloud scheduler jobs create http "${SCHEDULER_JOB}" \
      --location="${REGION}" \
      --project="${PROJECT_ID}" \
      --schedule="* * * * *" \
      --uri="${SERVICE_URL}/internal/v1/cron/tick" \
      --http-method=POST \
      --oidc-service-account-email="$(scheduler_sa_email)" \
      --oidc-token-audience="${SERVICE_URL}" \
      --quiet
  fi
}

cmd_pair() {
  require_project
  SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(status.url)')"
  info "浣跨敤鍙椾繚鎶ょ殑 OIDC 韬唤绛惧彂涓€娆℃€?5 鍒嗛挓璁惧閰嶅鐮?.."
  ID_TOKEN="$(gcloud auth print-identity-token --impersonate-service-account="$(scheduler_sa_email)" --audiences="${SERVICE_URL}" --include-email)"
  RESP="$(curl -sfS -X POST "${SERVICE_URL}/internal/v1/pairing-session" -H "Authorization: Bearer ${ID_TOKEN}")"
  echo ""
  echo "================ 鎵嬫満閰嶅淇℃伅 (5 鍒嗛挓鍐呮湁鏁堬紝鍗曟浣跨敤) ================"
  echo "${RESP}" | python3 -m json.tool 2>/dev/null || echo "${RESP}"
  if command -v qrencode >/dev/null 2>&1; then
    QR_PAYLOAD="$(echo "${RESP}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["qrPayload"])')"
    qrencode -t ANSIUTF8 "${QR_PAYLOAD}"
  else
    echo "鎻愮ず: 鍙湪 Android 绔€夋嫨銆屾墜鍔ㄨ緭鍏ラ厤瀵圭爜銆嶏紝鏍稿鏈嶅姟鍩熷悕涓庨」鐩?ID 鍚庡畬鎴愮粦瀹氥€?
  fi
  echo "======================================================================"
}

cmd_grant_vm() {
  require_project
  local zone="" instance=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --zone) zone="$2"; shift 2 ;;
      --instance) instance="$2"; shift 2 ;;
      *) die "鏈煡鍙傛暟: $1" ;;
    esac
  done
  [[ -n "${zone}" && -n "${instance}" ]] || die "鐢ㄦ硶: $0 grant-vm --zone <ZONE> --instance <INSTANCE_NAME>"
  info "浠呭鍗曚釜瀹炰緥 ${instance} (${zone}) 鎺堜簣鍚仠鏉冮檺 ${POWER_ROLE_ID}..."
  gcloud compute instances add-iam-policy-binding "${instance}" \
    --zone="${zone}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:$(control_sa_email)" \
    --role="projects/${PROJECT_ID}/roles/${POWER_ROLE_ID}"
  info "鎺堟潈瀹屾垚銆傚叾浠栨湭鎺堟潈瀹炰緥鍧囦笉鍙楀奖鍝嶃€?
}

cmd_revoke_vm() {
  require_project
  local zone="" instance=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --zone) zone="$2"; shift 2 ;;
      --instance) instance="$2"; shift 2 ;;
      *) die "鏈煡鍙傛暟: $1" ;;
    esac
  done
  [[ -n "${zone}" && -n "${instance}" ]] || die "鐢ㄦ硶: $0 revoke-vm --zone <ZONE> --instance <INSTANCE_NAME>"
  info "鎾ら攢鍗曚釜瀹炰緥 ${instance} (${zone}) 鐨勫惎鍋滄潈闄?.."
  gcloud compute instances remove-iam-policy-binding "${instance}" \
    --zone="${zone}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:$(control_sa_email)" \
    --role="projects/${PROJECT_ID}/roles/${POWER_ROLE_ID}"
  info "宸叉挙閿€璇ュ疄渚嬬殑鐢垫簮绠＄悊鏉冮檺锛屽彧璇绘祦閲忕粺璁′粛鍙甯稿伐浣溿€?
}

cmd_doctor() {
  require_project
  info "姝ｅ湪鎵ц misslsf 鎺у埗鏈嶅姟鍋ュ悍妫€鏌?.."
  SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(status.url)')"
  echo "Cloud Run URL : ${SERVICE_URL}"
  curl -sfS "${SERVICE_URL}/api/v1/health" | python3 -m json.tool 2>/dev/null || curl -sfS "${SERVICE_URL}/api/v1/health"
  echo ""
  info "妫€鏌?Cloud Scheduler 宸℃鐘舵€?"
  gcloud scheduler jobs describe "${SCHEDULER_JOB}" --location="${REGION}" --project="${PROJECT_ID}" --format='table(name,schedule,state,lastAttemptTime,status.code)'
  echo ""
  info "妫€鏌?Firestore 澶嶅悎绱㈠紩鐘舵€?"
  gcloud firestore indexes composite list --database="(default)" --project="${PROJECT_ID}" --format='table(name.basename(),queryScope,state,fields)'
}

cmd_uninstall() {
  require_project
  cat <<EOF
================ misslsf 鍗歌浇纭 ================
鍗冲皢浠呭垹闄ゆ湰宸ュ叿鍒涘缓鐨勬帶鍒惰祫婧愶紙椤圭洰: ${PROJECT_ID}锛夛細
  - Cloud Scheduler 浠诲姟: ${SCHEDULER_JOB}
  - Cloud Run 鏈嶅姟      : ${SERVICE_NAME}
  - Secret Manager 瀵嗛挜 : ${JWT_SECRET_NAME}, ${SMTP_SECRET_NAME} (鑻ュ瓨鍦?
  - 鏈嶅姟璐﹀彿            : $(control_sa_email), $(scheduler_sa_email)

銆愮粷瀵逛笉浼氳Е纰般€戞偍鐨?Compute Engine 涓氬姟涓绘満銆佺鐩樸€侀潤鎬?IP銆乂PC 涓庨槻鐏瑙勫垯銆?EOF
  read -r -p "杈撳叆 UNINSTALL 纭鍗歌浇: " confirm
  [[ "${confirm}" == "UNINSTALL" ]] || die "宸插彇娑堝嵏杞姐€?

  gcloud scheduler jobs delete "${SCHEDULER_JOB}" --location="${REGION}" --project="${PROJECT_ID}" --quiet || true
  gcloud run services delete "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --quiet || true
  gcloud secrets delete "${JWT_SECRET_NAME}" --project="${PROJECT_ID}" --quiet || true
  gcloud secrets delete "${SMTP_SECRET_NAME}" --project="${PROJECT_ID}" --quiet || true
  gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:$(control_sa_email)" \
    --role="projects/${PROJECT_ID}/roles/${VIEWER_ROLE_ID}" --quiet || true
  gcloud projects remove-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:$(control_sa_email)" \
    --role="roles/datastore.user" --quiet || true
  gcloud iam service-accounts delete "$(control_sa_email)" --project="${PROJECT_ID}" --quiet || true
  gcloud iam service-accounts delete "$(scheduler_sa_email)" --project="${PROJECT_ID}" --quiet || true
  info "鍗歌浇瀹屾垚銆備笟鍔℃湇鍔″櫒涓?Firestore 鍘嗗彶闆嗗悎鍧囧凡瀹夊叏淇濈暀锛堝闇€娓呯┖鏁版嵁鍙湪 Firestore 鎺у埗鍙版墜鍔ㄥ垹闄ら泦鍚堬級銆?
}

CMD="${1:-}"
shift || true
case "${CMD}" in
  deploy)
    require_project
    print_plan_and_confirm
    ensure_apis
    ensure_roles_and_sas
    ensure_firestore
    ensure_firestore_indexes
    ensure_secrets
    deploy_cloudrun_initial
    ensure_scheduler
    info "棣栨閮ㄧ讲瀹屾垚锛佸闇€绛惧彂鎵嬫満閰嶅鐮侊紝璇疯繍琛? ./deploy/gcp-deploy.sh pair"
    ;;
  update)
    require_project
    ensure_firestore_indexes
    deploy_cloudrun_incremental_update
    ensure_scheduler
    info "澧為噺鍗囩骇瀹屾垚锛佸叏閮?Firestore 鏁版嵁銆丟mail 閭瀵嗛挜涓庣幇鏈夐厤瀵硅澶囧潎宸蹭繚鐣欍€?
    ;;
  fix-indexes)
    require_project
    ensure_firestore_indexes
    info "Firestore 澶嶅悎绱㈠紩澧為噺淇瀹屾垚锛堟湭淇敼鎴栧垹闄や换浣曟暟鎹級銆?
    ;;
  pair) cmd_pair ;;
  grant-vm) cmd_grant_vm "$@" ;;
  revoke-vm) cmd_revoke_vm "$@" ;;
  doctor) cmd_doctor ;;
  uninstall) cmd_uninstall ;;
  *)
    cat <<USAGE
鐢ㄦ硶: $0 <deploy|update|fix-indexes|pair|grant-vm|revoke-vm|doctor|uninstall>
绀轰緥:
  MISSLSF_PROJECT_ID=my-project $0 deploy
  $0 update
  $0 fix-indexes
  $0 pair
  $0 grant-vm --zone asia-northeast1-a --instance vpn-tokyo
  $0 doctor
  $0 uninstall
USAGE
    exit 1
    ;;
esac
