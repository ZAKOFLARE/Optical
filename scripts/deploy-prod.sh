#!/usr/bin/env bash
# 安全部署：上传 → 备份 → 等旧进程真正退出 → 启动 → 健康校验 → 失败自动回滚
#
# 为什么需要它：pkill 之后进程还在优雅排空（最长 10s），此时立刻启动新进程
# 会撞上 "Address in use"，新进程直接退出——线上就这么空了一段时间。
# "等进程消失"必须是轮询，不是 sleep 2。
#
# 用法：
#   HOST=1.2.3.4 KEY=~/.ssh/id_ed25519 BIN=./target/release/optical ./scripts/deploy-prod.sh
# 可选：
#   PORT=22                  SSH 端口（默认 22）
#   DIR=/opt/Optical         远端目录（默认 /opt/Optical）
#   BOOT=optical_boot.sh     启动脚本（默认 optical_boot.sh，在 DIR 下）
#   HEALTH=http://127.0.0.1:19100/api/health   健康检查地址
#   WAIT_EXIT=25             等旧进程退出的上限（秒）
set -uo pipefail

HOST="${HOST:?需要 HOST（远端地址）}"
KEY="${KEY:?需要 KEY（私钥路径）}"
BIN="${BIN:?需要 BIN（本地二进制路径）}"
PORT="${PORT:-22}"
DIR="${DIR:-/opt/Optical}"
BOOT="${BOOT:-optical_boot.sh}"
HEALTH="${HEALTH:-http://127.0.0.1:19100/api/health}"
WAIT_EXIT="${WAIT_EXIT:-25}"

SSH=(ssh -i "$KEY" -o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=20 -p "$PORT" "root@$HOST")
SCP=(scp -i "$KEY" -o StrictHostKeyChecking=no -o BatchMode=yes -P "$PORT")

say() { printf '\033[36m[deploy]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[deploy] %s\033[0m\n' "$*" >&2; exit 1; }

[ -f "$BIN" ] || die "本地二进制不存在: $BIN"
VER="$("$BIN" --version 2>/dev/null | awk '{print $2}')"
say "待部署版本 ${VER:-unknown} → $HOST:$DIR"

say "1/5 上传"
"${SCP[@]}" "$BIN" "root@$HOST:$DIR/optical.new" || die "上传失败"

say "2/5 备份并替换"
"${SSH[@]}" "set -e; cd $DIR; cp -a optical optical.bak.\$(date +%s); install -m755 optical.new optical; echo replaced" \
  || die "替换二进制失败（旧进程仍在跑，文件可能被占用）"

# 关键一步：pkill 之后必须轮询到进程真的消失。优雅排空最长 10s，
# 抢跑就会 bind 失败，新进程自己退出，线上留空。
say "3/5 停旧进程并等待退出（上限 ${WAIT_EXIT}s）"
"${SSH[@]}" "pkill -x optical 2>/dev/null; for i in \$(seq 1 $WAIT_EXIT); do pgrep -x optical >/dev/null || exit 0; sleep 1; done; echo 'still-running' >&2; exit 1" \
  || die "旧进程 ${WAIT_EXIT}s 内未退出，已中止（不要强启，先查日志）"

say "4/5 启动"
"${SSH[@]}" "cd / && setsid $DIR/$BOOT > $DIR/optical.log 2>&1 < /dev/null & sleep 3; pgrep -x optical >/dev/null || { echo 'boot-failed' >&2; exit 1; }" \
  || die "启动失败，见远端 $DIR/optical.log"

say "5/5 健康校验"
OK=0
for _ in $(seq 1 10); do
  if "${SSH[@]}" "curl -sf -m 3 $HEALTH >/dev/null 2>&1"; then OK=1; break; fi
  sleep 1
done

if [ "$OK" = "1" ]; then
  say "部署成功：$(  "${SSH[@]}" "curl -s -m 3 $HEALTH" )"
  "${SSH[@]}" "cd $DIR && ls -t optical.bak.* 2>/dev/null | tail -n +4 | xargs -r rm -f" >/dev/null 2>&1
  exit 0
fi

# 回滚：健康不过就换回上一份备份，别让线上停在半死状态
say "健康校验失败，回滚到上一份备份"
"${SSH[@]}" "set -e; cd $DIR; PREV=\$(ls -t optical.bak.* 2>/dev/null | head -1); [ -n \"\$PREV\" ] && install -m755 \"\$PREV\" optical; pkill -x optical 2>/dev/null; for i in \$(seq 1 $WAIT_EXIT); do pgrep -x optical >/dev/null || break; sleep 1; done; cd / && setsid $DIR/$BOOT > $DIR/optical.log 2>&1 < /dev/null & sleep 3; curl -sf -m 3 $HEALTH >/dev/null && echo rolled-back-ok || echo rolled-back-but-unhealthy" \
  || true
die "部署失败，已尝试回滚——请人工确认"
