#!/bin/sh
# (in AlmaLinux 8, called by build-release.sh)  -> dist/bin/meshlan-linux-x86_64
set -eu
cd "$(dirname "$0")/.."
dnf -qy install python3.12 binutils gcc make >/dev/null 2>&1
make -s -C build/wireguard-tools/src wg PLATFORM=linux
strip -o build/linux-wg build/wireguard-tools/src/wg
mkdir -p build/linux-bin && install -m755 build/linux-wg build/linux-bin/wg && cp build/wireguard-tools/COPYING build/linux-bin/wg-COPYING
python3.12 -m venv build/venv
build/venv/bin/pip install -q --disable-pip-version-check -r packaging/requirements.txt
build/venv/bin/pyinstaller --onefile --clean --noconfirm --log-level WARN --name meshlan-linux-x86_64 \
    --distpath dist/bin --specpath build --runtime-hook "$PWD/packaging/restore_env.py" \
    --add-binary "$PWD/build/linux-bin/wg:bin" --add-data "$PWD/build/linux-bin/wg-COPYING:bin" meshlan.py
