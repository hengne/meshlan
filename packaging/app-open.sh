#!/bin/sh
# Started by meshlan.app: run the installer in a Terminal window.
res=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d) && cmd="$dir/meshlan.command"
q() { printf "'%s'" "$(printf %s "$1" | sed "s/'/'\\\\''/g")"; }
cat > "$cmd" <<X
#!/bin/sh
clear
rm -rf $(q "$dir")
echo '安装 meshlan。请输入这台 Mac 的登录密码（输入时不显示）。'
sudo env MESHLAN_TOOLS=$(q "$res/bin") $(q "$res/python/bin/python3") -I $(q "$res/meshlan.py") install || echo '安装没有完成。'
X
chmod 700 "$cmd"
exec ${MESHLAN_OPEN:-open -a Terminal} "$cmd"
