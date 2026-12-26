"""v1.3.3 staged rollout. No VM, IAM or billing changes. Preview by default."""
import argparse
import json
import os
import pathlib
import subprocess
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parents[1]
REGION = os.getenv("MISSLSF_REGION", "us-west1")
SERVICE = os.getenv("MISSLSF_SERVICE_NAME", "misslsf-control")
JOB = os.getenv("MISSLSF_SCHEDULER_JOB", "misslsf-minute-tick")
VERSION = "1.3.3"


def run(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", nargs="?", default="preview",
                        choices=["preview", "compat", "hourly", "rollback"])
    parser.add_argument("--confirm-project")
    parser.add_argument("--backups-verified", action="store_true")
    parser.add_argument("--dual-read-verified", action="store_true")
    args = parser.parse_args()
    project = run("gcloud", "config", "get-value", "project")
    require(project and project != "(unset)", "请先选择项目")
    statefile = pathlib.Path.home() / f".{project}-{REGION}-{SERVICE}-133.json"

    def gc(*cmd):
        return run("gcloud", *cmd, "--project", project)

    def inspect():
        raw = json.loads(gc("run", "services", "describe", SERVICE,
                            "--region", REGION, "--format=json(status)"))["status"]
        rev = raw["latestReadyRevisionName"]
        health = json.loads(run("curl", "-fsS", "--max-time", "20",
                                raw["url"] + "/api/v1/health"))
        require(health["projectId"] == project, "服务项目不一致")
        digest = gc("run", "revisions", "describe", rev, "--region", REGION,
                    "--format=value(status.imageDigest)")
        require("sha256:" in digest, "无法核实镜像摘要")
        return dict(project=project, region=REGION, service=SERVICE, revision=rev,
                    traffic=raw["traffic"], digest=digest, url=raw["url"],
                    api=health["apiVersion"], status=health["status"],
                    protection=health.get("protectionStatus", "unknown"))

    def write_state():
        tmp = statefile.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2))
        tmp.replace(statefile)

    def single(snapshot):
        t = [x for x in snapshot["traffic"] if x.get("percent", 0)]
        return (len(t) == 1 and t[0]["percent"] == 100
                and t[0]["revisionName"] == snapshot["revision"])

    os.umask(0o077)
    before = inspect()
    print(json.dumps(before, indent=2), flush=True)
    jobs = json.loads(gc("scheduler", "jobs", "list", "--location", REGION,
                         "--format=json(name,state,schedule,httpTarget.uri)"))
    active = [j for j in jobs if j["state"] == "ENABLED" and
              j.get("httpTarget", {}).get("uri") == before["url"] + "/internal/v1/cron/tick"]
    indexes = json.loads(gc("firestore", "indexes", "composite", "list",
                            "--database=(default)", "--format=json(name,state,fields)"))
    print("巡检任务", [j["name"] for j in active], "索引", Counter(i["state"] for i in indexes))
    if args.stage == "preview":
        q = ('resource.type="cloud_run_revision" AND resource.labels.service_name="'
             + SERVICE + '" AND httpRequest.requestUrl:"/agent/v1/usage"')
        rows = json.loads(gc("logging", "read", q, "--freshness=24h", "--limit=100",
                             "--format=json(resource.labels.revision_name,httpRequest.status,httpRequest.latency)"))
        groups = {}
        for row in rows:
            req = row["httpRequest"]
            key = (row["resource"]["labels"]["revision_name"], req.get("status"))
            groups.setdefault(key, []).append(float(req.get("latency", "0s").rstrip("s")))
        for key, times in groups.items():
            times.sort()
            print(key, "抽样数", len(times), "耗时秒 p50/p95", times[len(times)//2],
                  times[int((len(times)-1)*.95)])
        print("仅预检，未改动。请另行核对两台节点备份及同一结算窗口费用。")
        return
    require(args.confirm_project == project, "请显式确认当前项目")
    state = json.loads(statefile.read_text()) if statefile.exists() else {}
    if args.stage == "rollback":
        target = state["compat"] if state.get("hourlyStarted") else state["original"]
        target_map = ",".join(f"{t['revisionName']}={t['percent']}" for t in
                              target["traffic"] if t.get("percent"))
        require(target_map, "缺少目标分流记录")
        gc("run", "services", "update-traffic", SERVICE, "--region", REGION,
           "--to-revisions", target_map, "--quiet")
        restored = inspect()
        require(restored["api"] == target["api"] and
                {x["revisionName"]: x["percent"] for x in restored["traffic"] if x.get("percent")} ==
                {x["revisionName"]: x["percent"] for x in target["traffic"] if x.get("percent")},
                "回退后版本或流量与目标不符")
        print("已按记录恢复分流", target_map)
        return
    require(len(active) == 1 and active[0]["name"].endswith("/" + JOB)
            and active[0]["schedule"] == "* * * * *", "巡检任务不唯一或频率异常")
    require(single(before), "存在分流或未就绪版本，停止自动更新")
    require(before["status"] == "ok", "原服务异常")
    if args.stage == "compat":
        require(args.backups_verified and before["api"] in ("1.3.0", "1.3.1", "1.3.2"),
                "请先核实 v1.3.0–v1.3.2 和两台节点的可恢复备份")
        require(not state.get("hourlyStarted") or before["api"] in ("1.3.1", "1.3.2"), "已有新写入记录，禁止覆盖回退点")
        require(any(t.get("latestRevision") and t.get("percent")==100 for t in before["traffic"]),
                "原服务固定到指定修订，需人工核对分流")
        state = dict(original=before, indexes=indexes)
        write_state()
        overrides = json.loads((ROOT / "deploy/firestore.indexes.json").read_text())["fieldOverrides"]
        for field in overrides:
            gc("firestore", "indexes", "fields", "update", field["fieldPath"],
               "--collection-group", field["collectionGroup"], "--database=(default)",
               "--disable-indexes", "--quiet")
        env = dict(os.environ, MISSLSF_PROJECT_ID=project, MISSLSF_BUILD_MODE="cloud")
        subprocess.run(["bash", "deploy/gcp-deploy.sh", "update"], check=True, cwd=ROOT, env=env)
    else:
        require(args.dual_read_verified and before["api"] == VERSION
                and before["revision"] == state["compat"]["revision"]
                and before["digest"] == state["compat"]["digest"],
                "请先验证所有实例兼容双读、旧端和重复上报")
        state["hourlyStarted"] = True
        write_state()
        gc("run", "services", "update", SERVICE, "--region", REGION,
           "--update-env-vars=MISSLSF_USAGE_HOURLY=1", "--quiet")
    after = inspect()
    require(single(after) and after["api"] == VERSION and after["status"] == "ok"
            and after["revision"] != before["revision"], "未验证新修订，停止后续步骤")
    state[args.stage] = after
    write_state()
    subprocess.run(["bash", "deploy/gcp-deploy.sh", "doctor"], check=True, cwd=ROOT)
    print(json.dumps(after, indent=2), "本地分流与镜像记录", statefile)


if __name__ == "__main__":
    main()

