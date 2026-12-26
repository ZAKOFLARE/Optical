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
#   SUPERVISOR_PROGRAM=Optical:Optical_00   若服务由 supervisor 托管（如 1Panel），
#                            改用 supervisorctl stop/start，不执行 pkill + boot 脚本
set -uo pipefail

HOST="${HOST:?需要 HOST（远端地址）}"
KEY="${KEY:?需要 KEY（私钥路径）}"
BIN="${BIN:?需要 BIN（本地二进制路径）}"
PORT="${PORT:-22}"
DIR="${DIR:-/opt/Optical}"
BOOT="${BOOT:-optical_boot.sh}"
# 健康地址不给 scheme：管理面开了 admin.tls 之后是 https + 自签证书，
# 写死 http:// 只会让探针误判失败、触发不必要的回滚。
HEALTH="${HEALTH:-127.0.0.1:19100/api/health}"
WAIT_EXIT="${WAIT_EXIT:-25}"
SUPERVISOR_PROGRAM="${SUPERVISOR_PROGRAM:-}"

SSH=(ssh -i "$KEY" -o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=20 -p "$PORT" "root@$HOST")
SCP=(scp -i "$KEY" -o StrictHostKeyChecking=no -o BatchMode=yes -P "$PORT")

say() { printf '\033[36m[deploy]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[deploy] %s\033[0m\n' "$*" >&2; exit 1; }

[ -f "$BIN" ] || die "本地二进制不存在: $BIN"
# 交叉编译出来的 Linux 二进制在本地跑不起来，--version 拿不到就别硬猜；
# 允许用 VER=x.y.z 覆盖，否则退回从文件名里抠。
VER="${VER:-$("$BIN" --version 2>/dev/null | awk '{print $2}')}"
[ -n "$VER" ] || VER="$(basename "$BIN" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
say "待部署版本 ${VER:-未知} → $HOST:$DIR"

say "1/5 上传"
"${SCP[@]}" "$BIN" "root@$HOST:$DIR/optical.new" || die "上传失败"

say "2/5 备份并替换"
"${SSH[@]}" "set -e; cd $DIR; cp -a optical optical.bak.\$(date +%s); install -m755 optical.new optical; echo replaced" \
  || die "替换二进制失败（旧进程仍在跑，文件可能被占用）"

# 关键一步：停掉旧进程后必须轮询到它真的消失。优雅排空最长 10s，
# 抢跑就会 bind 失败，新进程自己退出，线上留空。
if [ -n "$SUPERVISOR_PROGRAM" ]; then
  say "3/5 supervisor 停止 $SUPERVISOR_PROGRAM 并等待退出（上限 ${WAIT_EXIT}s）"
  "${SSH[@]}" "supervisorctl stop '$SUPERVISOR_PROGRAM' >/dev/null 2>&1 || true; for i in \$(seq 1 $WAIT_EXIT); do pgrep -x optical >/dev/null || exit 0; sleep 1; done; echo 'still-running' >&2; exit 1" \
    || die "旧进程 ${WAIT_EXIT}s 内未退出，已中止（不要强启，先查日志）"

  say "4/5 supervisor 启动"
  "${SSH[@]}" "supervisorctl start '$SUPERVISOR_PROGRAM' >/dev/null; sleep 3; n=\$(pgrep -x optical | wc -l); if [ \"\$n\" != \"1\" ]; then echo \"启动异常：optical 进程数 \$n（应为 1）\" >&2; exit 1; fi" \
    || die "启动失败，见 supervisor 日志"
else
  say "3/5 停旧进程并等待退出（上限 ${WAIT_EXIT}s）"
  "${SSH[@]}" "pkill -x optical 2>/dev/null; for i in \$(seq 1 $WAIT_EXIT); do pgrep -x optical >/dev/null || exit 0; sleep 1; done; echo 'still-running' >&2; exit 1" \
    || die "旧进程 ${WAIT_EXIT}s 内未退出，已中止（不要强启，先查日志）"

  say "4/5 启动"
  # 用 heredoc 传脚本：内联引号里塞 `&`/重定向容易让 ssh 通道挂住，
  # 而且必须校验"恰好 1 个进程"——多起一个会撞 Address in use 然后自己死掉，
  # 顺手把上一个实例的日志覆盖掉，等于把现场毁了。
  "${SSH[@]}" bash -s <<REMOTE || die "启动失败，见远端 $DIR/optical.log"
set -e
cd /
setsid $DIR/$BOOT > $DIR/optical.log 2>&1 < /dev/null &
sleep 3
n=\$(pgrep -x optical | wc -l)
if [ "\$n" != "1" ]; then echo "启动异常：optical 进程数 \$n（应为 1）" >&2; exit 1; fi
REMOTE
fi

say "5/5 健康校验"
# 探针同时试 http 与 https：管理面可能已切到 TLS（admin.tls = auto），
# 自签证书用 -k 放行——这里只关心"进程活着且能应答"，不关心证书可信度。
PROBE_CMD="curl -sf -m 3 http://$HEALTH -o /dev/null 2>/dev/null || curl -sfk -m 3 https://$HEALTH -o /dev/null 2>/dev/null"
OK=0
for _ in $(seq 1 10); do
  if "${SSH[@]}" "$PROBE_CMD"; then OK=1; break; fi
  sleep 1
done

if [ "$OK" = "1" ]; then
  say "部署成功：$(  "${SSH[@]}" "curl -s -m 3 http://$HEALTH 2>/dev/null || curl -sk -m 3 https://$HEALTH 2>/dev/null" )"
  "${SSH[@]}" "cd $DIR && ls -t optical.bak.* 2>/dev/null | tail -n +4 | xargs -r rm -f" >/dev/null 2>&1
  exit 0
fi

# 回滚：健康不过就换回上一份备份，别让线上停在半死状态
say "健康校验失败，回滚到上一份备份"
if [ -n "$SUPERVISOR_PROGRAM" ]; then
  "${SSH[@]}" bash -s <<REMOTE || true
cd $DIR
PREV=\$(ls -t optical.bak.* 2>/dev/null | head -1)
supervisorctl stop '$SUPERVISOR_PROGRAM' >/dev/null 2>&1 || true
for i in \$(seq 1 $WAIT_EXIT); do pgrep -x optical >/dev/null || break; sleep 1; done
[ -n "\$PREV" ] && install -m755 "\$PREV" optical
supervisorctl start '$SUPERVISOR_PROGRAM' >/dev/null 2>&1 || true
sleep 3
{ curl -sf -m 3 http://$HEALTH >/dev/null || curl -sfk -m 3 https://$HEALTH >/dev/null; } && echo rolled-back-ok || echo rolled-back-but-unhealthy
REMOTE
else
  "${SSH[@]}" bash -s <<REMOTE || true
cd $DIR
PREV=\$(ls -t optical.bak.* 2>/dev/null | head -1)
[ -n "\$PREV" ] && install -m755 "\$PREV" optical
pkill -x optical 2>/dev/null
for i in \$(seq 1 $WAIT_EXIT); do pgrep -x optical >/dev/null || break; sleep 1; done
cd /
setsid $DIR/$BOOT > $DIR/optical.log 2>&1 < /dev/null &
sleep 3
{ curl -sf -m 3 http://$HEALTH >/dev/null || curl -sfk -m 3 https://$HEALTH >/dev/null; } && echo rolled-back-ok || echo rolled-back-but-unhealthy
REMOTE
fi
die "部署失败，已尝试回滚——请人工确认"
