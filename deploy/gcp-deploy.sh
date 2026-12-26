#!/usr/bin/env bash
# ==============================================================================
# misslsf Self-Hosted Cloud Control Plane - Auditable Google Cloud Deploy Script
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
    die "请先执行 gcloud config set project <ID> 或设置 MISSLSF_PROJECT_ID"
  fi
}

control_sa_email() { echo "${CONTROL_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"; }
scheduler_sa_email() { echo "${SCHEDULER_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"; }

print_plan_and_confirm() {
  cat <<EOF

================ misslsf 部署预览 ================
目标项目 ${PROJECT_ID}，Cloud Run 区域 ${REGION}，Firestore 位置 ${FIRESTORE_LOCATION}
创建或更新以下资源
  1. Artifact Registry 镜像仓库 ${AR_REPO}
  2. Firestore 默认数据库及复合索引
  3. 服务账号 $(control_sa_email) 和 $(scheduler_sa_email)
  4. Secret Manager 密钥 ${JWT_SECRET_NAME}，可选 ${SMTP_SECRET_NAME}
  5. Cloud Run 服务 ${SERVICE_NAME}
  6. 每分钟执行的 Cloud Scheduler 任务 ${SCHEDULER_JOB}

控制服务获得项目监控读取和数据库读写权限。单台虚拟机的启停权限需另行用 grant-vm 授予。
上述资源、构建、日志和网络流量可能产生费用，请先核对项目和预算。
===================================================
EOF
  read -r -p "确认在以上项目部署？[y/N] " ans
  [[ "${ans}" == "y" || "${ans}" == "Y" ]] || die "已取消部署"
}

ensure_apis() {
  info "启用 Google Cloud API"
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
  info "同步 IAM 角色 ${VIEWER_ROLE_ID} 和 ${POWER_ROLE_ID}"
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

  info "授予控制服务只读监控及 Firestore 访问权限"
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
    info "初始化 Firestore 数据库 ${FIRESTORE_LOCATION}"
    gcloud firestore databases create --database="(default)" --location="${FIRESTORE_LOCATION}" --type=firestore-native --project="${PROJECT_ID}"
  else
    info "保留现有 Firestore 数据库"
  fi
}

ensure_firestore_indexes() {
  [[ -f "${INDEXES_FILE}" ]] || die "找不到索引配置 ${INDEXES_FILE}"
  info "核对并补齐 Firestore 复合索引"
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
        print(f"[misslsf]   [CREATING] {desc} 正在后台构建")
        created_any = True
        continue

    print(f"[misslsf]   [CREATE]   创建复合索引 {desc}")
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
            print(f"[ERROR] 创建索引失败 {desc}\n{combined}", file=sys.stderr)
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
        print("[misslsf] 全部 Firestore 复合索引已就绪 (READY)")
        break
    if time.time() >= deadline:
        print(f"[ERROR] 等待超时，以下索引尚未就绪，请稍后重试 {pending}", file=sys.stderr)
        sys.exit(1)
    if created_any:
        print(f"[misslsf] 等待索引就绪 {pending} ...")
    time.sleep(5)
PYEOF
}

ensure_secrets() {
  if ! gcloud secrets describe "${JWT_SECRET_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    info "生成 JWT 签名密钥并保存至 Secret Manager"
    gcloud secrets create "${JWT_SECRET_NAME}" --replication-policy="automatic" --project="${PROJECT_ID}"
    openssl rand -hex 32 | tr -d '\n' | gcloud secrets versions add "${JWT_SECRET_NAME}" --data-file=- --project="${PROJECT_ID}"
  fi
  gcloud secrets add-iam-policy-binding "${JWT_SECRET_NAME}" \
    --member="serviceAccount:$(control_sa_email)" \
    --role="roles/secretmanager.secretAccessor" --project="${PROJECT_ID}" --quiet >/dev/null

  echo ""
  read -r -p "现在配置 Gmail 告警？也可稍后在应用中配置 [y/N] " cfg_mail
  SMTP_ENV_ARGS=""
  SMTP_SECRET_ARGS=""
  if [[ "${cfg_mail}" == "y" || "${cfg_mail}" == "Y" ]]; then
    read -r -p "发件 Gmail 地址 " gmail_user
    read -r -p "收件邮箱（默认与发件邮箱相同） " alert_to
    alert_to="${alert_to:-${gmail_user}}"
    read -r -s -p "Google 应用专用密码（输入不显示） " gmail_pass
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
    info "创建镜像仓库 ${AR_REPO}"
    gcloud artifacts repositories create "${AR_REPO}" --repository-format=docker --location="${REGION}" --project="${PROJECT_ID}"
  fi

  IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}:latest"
  if [[ "${MISSLSF_BUILD_MODE:-auto}" != cloud ]] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    info "使用本地 Docker 构建并推送 ${IMAGE}"
    gcloud auth configure-docker "${REGION}-docker.pkg.dev" --quiet
    docker build -f "${REPO_ROOT}/control-plane/Dockerfile" -t "${IMAGE}" "${REPO_ROOT}"
    docker push "${IMAGE}"
  else
    info "使用 Cloud Build 构建 ${IMAGE}"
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
  info "部署 Cloud Run 服务 ${SERVICE_NAME}"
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
    --set-env-vars="MISSLSF_GCP_PROJECT=${PROJECT_ID},MISSLSF_PROVIDER=gcp,MISSLSF_STORE=firestore,MISSLSF_USAGE_HOURLY=1,MISSLSF_SCHEDULER_SA_EMAIL=$(scheduler_sa_email)${SMTP_ENV_ARGS:-}" \
    --set-secrets="MISSLSF_JWT_SIGNING_KEY=${JWT_SECRET_NAME}:latest${SMTP_SECRET_ARGS:-}" \
    --quiet

  SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(status.url)')"
  gcloud run services update "${SERVICE_NAME}" \
    --region="${REGION}" \
    --project="${PROJECT_ID}" \
    --update-env-vars="MISSLSF_PUBLIC_URL=${SERVICE_URL}" \
    --quiet >/dev/null
  info "服务已就绪 ${SERVICE_URL}"
}

deploy_cloudrun_incremental_update() {
  build_and_push_image
  info "更新 Cloud Run 服务 ${SERVICE_NAME}"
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
  info "服务已更新 ${SERVICE_URL}"
}

ensure_scheduler() {
  SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(status.url)')"
  info "配置每分钟运行的任务 ${SCHEDULER_JOB}"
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
  info "申请 5 分钟有效的一次性配对码"
  ID_TOKEN="$(gcloud auth print-identity-token --impersonate-service-account="$(scheduler_sa_email)" --audiences="${SERVICE_URL}" --include-email)"
  RESP="$(curl -sfS -X POST "${SERVICE_URL}/internal/v1/pairing-session" -H "Authorization: Bearer ${ID_TOKEN}")"
  echo ""
  echo "手机配对信息（5 分钟内有效，仅使用一次，请勿转发）"
  echo "${RESP}" | python3 -m json.tool 2>/dev/null || echo "${RESP}"
  if command -v qrencode >/dev/null 2>&1; then
    QR_PAYLOAD="$(echo "${RESP}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["qrPayload"])')"
    qrencode -t ANSIUTF8 "${QR_PAYLOAD}"
  else
    echo "可在 Android 应用中手动输入配对信息。"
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
      *) die "未知参数 $1" ;;
    esac
  done
  [[ -n "${zone}" && -n "${instance}" ]] || die "用法 $0 grant-vm --zone <ZONE> --instance <NAME>"
  info "授予实例 ${instance} (${zone}) 启停权限"
  gcloud compute instances add-iam-policy-binding "${instance}" \
    --zone="${zone}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:$(control_sa_email)" \
    --role="projects/${PROJECT_ID}/roles/${POWER_ROLE_ID}"
  info "授权完成"
}

cmd_revoke_vm() {
  require_project
  local zone="" instance=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --zone) zone="$2"; shift 2 ;;
      --instance) instance="$2"; shift 2 ;;
      *) die "未知参数 $1" ;;
    esac
  done
  [[ -n "${zone}" && -n "${instance}" ]] || die "用法 $0 revoke-vm --zone <ZONE> --instance <NAME>"
  info "撤销实例 ${instance} (${zone}) 启停权限"
  gcloud compute instances remove-iam-policy-binding "${instance}" \
    --zone="${zone}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:$(control_sa_email)" \
    --role="projects/${PROJECT_ID}/roles/${POWER_ROLE_ID}"
  info "撤销完成"
}

cmd_doctor() {
  require_project
  info "检查服务健康状态"
  SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region="${REGION}" --project="${PROJECT_ID}" --format='value(status.url)')"
  echo "Cloud Run URL : ${SERVICE_URL}"
  curl -sfS "${SERVICE_URL}/api/v1/health" | python3 -m json.tool 2>/dev/null || curl -sfS "${SERVICE_URL}/api/v1/health"
  echo ""
  info "检查固定邀请入口和默认账户的发码能力"
  curl -fsS "${SERVICE_URL}/join" | grep -F 'src="/join/assets/join.js"' >/dev/null || die "未找到 V1.3 邀请页面，请检查部署版本"
  curl -fsS "${SERVICE_URL}/api/v1/health" | python3 -c 'import json,sys; caps=json.load(sys.stdin).get("capabilities",[]); print("device_code_v3 已启用" if "device_code_v3" in caps else "device_code_v3 未启用，请检查网页邀请开关")'
  info "检查定时任务"
  gcloud scheduler jobs describe "${SCHEDULER_JOB}" --location="${REGION}" --project="${PROJECT_ID}" --format='table(name,schedule,state,lastAttemptTime,status.code)'
  echo ""
  info "检查 Firestore 索引"
  gcloud firestore indexes composite list --database="(default)" --project="${PROJECT_ID}" --format='table(name.basename(),queryScope,state,fields)'
}

cmd_uninstall() {
  require_project
  cat <<EOF
================ misslsf 卸载预览 ================
项目 ${PROJECT_ID}
  - 定时任务 ${SCHEDULER_JOB}
  - Cloud Run 服务 ${SERVICE_NAME}
  - 密钥 ${JWT_SECRET_NAME}, ${SMTP_SECRET_NAME}（如存在）
  - 服务账号 $(control_sa_email), $(scheduler_sa_email)

保留虚拟机、网络、Firestore 数据库和镜像仓库。保留的资源可能继续计费。
EOF
  read -r -p "输入 UNINSTALL 确认删除上述控制资源 " confirm
  [[ "${confirm}" == "UNINSTALL" ]] || die "已取消卸载"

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
  info "卸载流程结束，请检查上方错误。Firestore 数据保留。"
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
    info "部署完成，使用 $0 pair 配对手机"
    ;;
  update)
    require_project
    ensure_firestore_indexes
    deploy_cloudrun_incremental_update
    ensure_scheduler
    info "增量更新完成"
    ;;
  fix-indexes)
    require_project
    ensure_firestore_indexes
    info "Firestore 索引检查完成"
    ;;
  pair) cmd_pair ;;
  grant-vm) cmd_grant_vm "$@" ;;
  revoke-vm) cmd_revoke_vm "$@" ;;
  doctor) cmd_doctor ;;
  uninstall) cmd_uninstall ;;
  *)
    cat <<USAGE
用法 $0 <deploy|update|fix-indexes|pair|grant-vm|revoke-vm|doctor|uninstall>
示例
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
