"""Local single-machine agent update. Never register or replace a live DB."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time

UNIT = "misslsf-agent.service"
DATA = Path("/var/lib/misslsf-agent")
LIVE = Path("/usr/local/bin/misslsf-agent")
HERE = Path(__file__).resolve().parent
SAVED = Path("/var/backups/misslsf-v1.3.1")
BINARY = HERE / "misslsf-agent"


def require(ok, why):
    if not ok:
        raise SystemExit(why)


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def queue(db):
    return db.execute("SELECT count(*),min(sampled_at_utc),max(sampled_at_utc) FROM pending_deltas").fetchone()


def backup(db, target):
    with sqlite3.connect(target) as dest:
        db.backup(dest)
        require(dest.execute("PRAGMA quick_check").fetchone() == ("ok",), "备份校验失败")
        print("备份队列", queue(dest))


def replace(src):
    with tempfile.NamedTemporaryFile(dir=LIVE.parent, delete=False) as tmp:
        with src.open("rb") as f:
            shutil.copyfileobj(f, tmp)
        tmp.flush()
        os.fsync(tmp.fileno())
    path = Path(tmp.name)
    path.chmod(0o755)
    require(sha(path) == sha(src), "程序复制校验失败")
    path.replace(LIVE)
    subprocess.run(["systemctl", "restart", UNIT], check=True)
    time.sleep(5)
    require(run("systemctl", "is-active", UNIT) == "active", "服务未运行")
    pid = int(run("systemctl", "show", "-p", "MainPID", "--value", UNIT))
    require(sha(Path(f"/proc/{pid}/exe")) == sha(src), "运行中程序摘要不符")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("stage", choices=["preview", "backup", "apply", "rollback"], nargs="?", default="preview")
    parser.add_argument("--confirm-host")
    parser.add_argument("--cloud-verified", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid() == 0, "请在目标 VM 上使用 sudo")
    require(platform.machine() == "x86_64" and LIVE.is_file() and (DATA / "config.json").is_file(), "不匹配默认 amd64 安装")
    service = run("systemctl", "show", "-p", "ExecStart", "--value", UNIT)
    require(str(LIVE) in service and "--data-dir" not in service, "请核对实际程序和数据路径")
    host = platform.node()
    print("目标主机", host, "当前 SHA256", sha(LIVE), "磁盘可用 MiB", shutil.disk_usage(DATA).free >> 20)
    logs = run("journalctl", "-u", UNIT, "--since", "24 hours ago", "--no-pager", "-o", "cat")
    versions = re.findall(r"misslsf-agent v([0-9.]+) running", logs)
    print("最近启动版本", versions[-1] if versions else "未知")
    kinds = ["usage upload failed", "USAGE_FAILED", "deadline exceeded", "too large",
             "maximum", "timeout", "SQLite delete", "HTTP 429", "HTTP 500", "authentication failed"]
    print("24 小时错误关键词计数", {k: logs.lower().count(k.lower()) for k in kinds})
    old = SAVED / "agent.previous"
    with sqlite3.connect((DATA / "agent.db").as_uri() + "?mode=ro", uri=True) as db:
        print("队列条数、最早和最新采样 UTC", queue(db))
        if args.stage == "preview":
            print("仅预检。间隔 10 分钟复测。")
            return
        require(args.confirm_host == host, "请确认本机主机名")
        if args.stage == "backup":
            require(not SAVED.exists(), "备份目录已存在，拒绝覆盖原回退点")
            SAVED.mkdir(mode=0o700, parents=True)
            backup(db, SAVED / "snapshot.db")
            shutil.copy2(LIVE, old)
            (SAVED / "previous.sha256").write_text(sha(old))
            require(sha(old) == sha(LIVE), "备份程序校验失败")
            print("备份成功", SAVED)
            return
    require(sha(old) == (SAVED / "previous.sha256").read_text(), "旧程序备份校验失败")
    if args.stage == "rollback":
        replace(old)
        print("已恢复原程序，当前队列保留")
        return
    require(args.cloud_verified and sha(LIVE) == sha(old), "先验收云端并核对原程序")
    require(sha(BINARY) == (HERE / "agent.sha256").read_text().split()[0], "新版 SHA256 不匹配")
    try:
        replace(BINARY)
        require(run(str(LIVE), "--version") == "1.3.1", "新版本号不符")
    except (Exception, SystemExit):
        replace(old)
        raise
    print("本机已更新，请验证握手、撤销、配置版本及队列，观察至少 30 分钟。")


if __name__ == "__main__":
    main()

