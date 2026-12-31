#!/bin/bash
# Builds all release files on one Linux x86_64 machine -> dist/release/. Needs podman and curl.
#   Linux:          PyInstaller inside AlmaLinux 8
#   macOS, Windows: nothing is cross-compiled. `science` joins python-build-standalone's
#                   ready-made Python for that system with the scripts into one file.
set -euo pipefail
cd "$(dirname "$0")/.."
V=0.21.2 S=build/tools/science-fat-linux-x86_64
rm -rf build/stage dist; mkdir -p build/tools build/stage dist/bin dist/release
if [ ! -x $S ]; then
  (cd build/tools; U=https://github.com/a-scie/lift/releases/download/v$V/science-fat-linux-x86_64
   curl -sSfLO $U; curl -sSfLO $U.sha256; sha256sum -c science-fat-linux-x86_64.sha256; chmod +x science-fat-linux-x86_64)
fi
podman run --rm --security-opt label=disable -v "$PWD:/src" -w /src docker.io/library/almalinux:8 \
  sh -ec 'dnf -qy install python3.12 binutils >/dev/null 2>&1; packaging/build-linux.sh python3.12' &
cp meshlan.py packaging/{windows_main.py,macos.toml,windows.toml} build/stage
for os in macos windows; do (cd build/stage; ../../$S lift build --use-platform-suffix --dest-dir ../../dist/bin $os.toml); done
wait $!
ls -l dist/bin
pack() { # <binary in dist/bin> <name inside> <archive name>
  local d=build/stage/$3; mkdir -p "$d"; cp "dist/bin/$1" "$d/$2"; chmod 755 "$d/$2"; cp README.md network.example.json "$d"
  case $3 in *windows*) (cd build/stage; python3 -m zipfile -c "../../dist/release/$3.zip" "$3");;
             *) tar -C build/stage --owner=0 --group=0 --numeric-owner -czf "dist/release/$3.tar.gz" "$3";; esac; }
pack meshlan-linux-x86_64 meshlan meshlan-linux-x86_64
pack meshlan-macos-aarch64 meshlan meshlan-macos-arm64
pack meshlan-macos-x86_64 meshlan meshlan-macos-x86_64
pack meshlan-config-windows-x86_64.exe meshlan-config.exe meshlan-config-windows-x86_64
(cd dist/release; sha256sum meshlan-* > SHA256SUMS; cat SHA256SUMS)
