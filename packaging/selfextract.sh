#!/bin/sh
# meshlan installer for Linux x86_64. Run:  sh meshlan-install-linux-x86_64.sh
# Options: --no-wizard (install only), --check (verify and stop). Remove later with: meshlan uninstall
set -eu
sum=@SUM@ lines=@LINES@
[ "$(uname -sm)" = "Linux x86_64" ] || { echo "这个安装包只支持 Linux x86_64，本机是 $(uname -sm)。"; exit 1; }
command -v ip >/dev/null || { echo '缺少 iproute2（ip 命令），请先安装。'; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; trap 'exit 1' INT TERM
tail -n +"$lines" "$0" > "$tmp/meshlan"
[ "$(sha256sum "$tmp/meshlan" | cut -d' ' -f1)" = "$sum" ] || { echo '安装包不完整，请重新下载。'; exit 1; }
[ "${1:-}" = --check ] && { echo '安装包完整。'; exit 0; }
chmod 755 "$tmp/meshlan"
[ -t 0 ] || set -- --no-wizard
"$tmp/meshlan" install "$@"
exit
