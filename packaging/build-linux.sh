#!/bin/sh
# packaging/build-linux.sh <python>   -> dist/bin/meshlan-linux-x86_64
# Run it on an old distribution (build-release.sh uses AlmaLinux 8): the result needs at least that glibc.
set -eu
cd "$(dirname "$0")/.."
"$1" -m venv build/venv
build/venv/bin/pip install -q --disable-pip-version-check -r packaging/requirements.txt
build/venv/bin/pyinstaller --onefile --clean --noconfirm --log-level WARN --name "meshlan-linux-$(uname -m)" \
    --distpath dist/bin --specpath build --runtime-hook "$PWD/packaging/restore_env.py" meshlan.py
