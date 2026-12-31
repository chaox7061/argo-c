#!/bin/sh
# argo-c one-click install: sh argo-c.sh <TUNNEL_TOKEN> <UUID> <WS_PATH>
set -eu
TOKEN=${1:?usage: sh argo-c.sh <TUNNEL_TOKEN> <UUID> <WS_PATH>}
UUID=${2:?usage: sh argo-c.sh <TUNNEL_TOKEN> <UUID> <WS_PATH>}
WSPATH=${3:?usage: sh argo-c.sh <TUNNEL_TOKEN> <UUID> <WS_PATH>}
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported arch $(uname -m)"; exit 1 ;;
esac
curl -fsSL "https://raw.githubusercontent.com/chaox7061/argo-c/v1.4/bin/argo-c-$ARCH" -o /usr/local/bin/argo-c.new
chmod +x /usr/local/bin/argo-c.new
mv /usr/local/bin/argo-c.new /usr/local/bin/argo-c
umask 077
printf 'TUNNEL_TOKEN=%s\n' "$TOKEN" > /etc/argo-c.env
chmod 600 /etc/argo-c.env
if command -v rc-service >/dev/null 2>&1; then
  cat > /etc/init.d/argo-c <<EOF
#!/sbin/openrc-run
description="argo-c tunnel"
supervisor=supervise-daemon
command=/usr/local/bin/argo-c
command_args="--uuid $UUID --ws-path $WSPATH"
output_log=/var/log/argo-c.log
error_log=/var/log/argo-c.log
respawn_delay=10
respawn_max=0
respawn_period=1800
depend() { need net; }
start_pre() { set -a; . /etc/argo-c.env; set +a; export TUNNEL_TOKEN; }
EOF
  chmod +x /etc/init.d/argo-c
  rc-update add argo-c default
  rc-service argo-c restart
elif command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/argo-c.service <<EOF
[Unit]
Description=argo-c tunnel
After=network.target
[Service]
EnvironmentFile=/etc/argo-c.env
ExecStart=/usr/local/bin/argo-c --uuid $UUID --ws-path $WSPATH
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable argo-c
  systemctl restart argo-c
else
  echo "no OpenRC/systemd found; binary at /usr/local/bin/argo-c"
  exit 1
fi
echo "argo-c installed"
