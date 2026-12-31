#!/bin/bash
# packaging/build-release.sh <version>   -> dist/release/
# Builds all release files on one Linux x86_64 machine. Needs podman, git, curl, python3 with pip.
#   Linux:    PyInstaller and wg compiled inside AlmaLinux 8; plus the same file with a shell installer
#   macOS:    `science` / .app + .dmg around python-build-standalone's ready-made Python,
#             wg and wireguard-go from Homebrew's bottles. Only the 30-line app launcher is compiled.
#   Windows:  `science` with the ready-made Python, installer by NSIS
# RCODESIGN=<path of rcodesign> gives the .app an ad-hoc signature (no certificate, no identity).
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$1 SCIENCE=0.21.2 WGTOOLS=v1.0.20260223 WGCOMMIT=49ce333da02056ae7b22ee2aeb6afe8aaed79b19 ZIG=0.17.1
PBS=20261215 PYV=3.12.16 S=$PWD/build/tools/science-fat-linux-x86_64 POD="podman --cgroup-manager=cgroupfs"
RCODESIGN=${RCODESIGN-$(command -v rcodesign || true)}
rm -rf build/stage dist; mkdir -p build/tools build/stage dist/bin dist/release

fetch() { # <file in build/tools> <sha256 or -> <url> [curl options]: download once, check every time
  local f=build/tools/$1 sum=$2 url=$3; shift 3
  [ -f "$f" ] || { curl -sSfL "$@" -o "$f.part" "$url" && mv "$f.part" "$f"; }
  [ "$sum" = - ] || echo "$sum  $f" | sha256sum -c --quiet
}
B=https://ghcr.io/v2/homebrew/core A=(-H 'Authorization: Bearer QQ==')
bottle() { fetch "$1-$2.tar.gz" "$3" "$B/$1/blobs/sha256:$3" "${A[@]}"; }
L=https://github.com/a-scie/lift/releases/download/v$SCIENCE/science-fat-linux-x86_64
P=https://github.com/astral-sh/python-build-standalone/releases/download/$PBS
fetch science-fat-linux-x86_64 - $L & fetch science.sha256 - $L.sha256 &
bottle wireguard-tools arm64 a8103231bca48f4d0db2257a2429f1f3ec18203cc654c48b24736552b3623128 &
bottle wireguard-tools x86_64 82e2046eb5642fd202ed22a2012cc1ef2c62b0c95499865bb040801ee37f525a &
bottle wireguard-go arm64 b1c19618a231e9ca6c62dd268de8ab8905256d96540a252f0cebf05548a3939c &
bottle wireguard-go x86_64 db6d403f493b281677d95e79448776275d37b728b966fe23f80f1079ecf35d61 &
fetch pbs.sha256 - $P/SHA256SUMS &
for m in aarch64 x86_64; do fetch py-$m.tar.gz - "$P/cpython-$PYV%2B$PBS-$m-apple-darwin-install_only_stripped.tar.gz" & done
[ -d build/tools/zig ] || python3 -m pip install -q --disable-pip-version-check --target build/tools/zig ziglang==$ZIG &
if [ ! -d build/wireguard-tools ]; then
  git clone -q --depth 1 -b $WGTOOLS https://github.com/WireGuard/wireguard-tools build/wireguard-tools
fi
[ "$(git -C build/wireguard-tools rev-parse HEAD)" = $WGCOMMIT ]
for j in $(jobs -p); do wait "$j"; done
(cd build/tools; sha256sum -c --quiet science.sha256; chmod +x science-fat-linux-x86_64
 for m in aarch64 x86_64; do
   echo "$(grep " cpython-$PYV+$PBS-$m-apple-darwin-install_only_stripped.tar.gz$" pbs.sha256 | cut -d' ' -f1)  py-$m.tar.gz" | sha256sum -c --quiet; done)
git -C build/wireguard-tools archive --prefix=wireguard-tools-$WGTOOLS/ HEAD | gzip -n > dist/release/wireguard-tools-$WGTOOLS-source.tar.gz

$POD run --rm --security-opt label=disable -v "$PWD:/src" docker.io/library/almalinux:8 sh /src/packaging/build-linux.sh &
LINUX=$!
$POD image exists localhost/meshlan-build || printf 'FROM docker.io/library/ubuntu:24.04\nRUN apt-get update -q && apt-get install -qy --no-install-recommends nsis xorriso >/dev/null\n' |
  $POD build -q -t localhost/meshlan-build - >/dev/null

mac() { # <arm64|x86_64> <python arch> <zig arch>
  local d=build/stage/$1 app=build/stage/$1/dmg/meshlan.app/Contents; mkdir -p $d/tools/bin $app/MacOS
  tar -xzf build/tools/wireguard-tools-$1.tar.gz -C $d; tar -xzf build/tools/wireguard-go-$1.tar.gz -C $d
  install -m755 $d/wireguard-tools/*/bin/wg $d/wireguard-go/*/bin/wireguard-go $d/tools/bin
  cp build/wireguard-tools/COPYING $d/tools/bin/wg-COPYING; cp $d/wireguard-go/*/LICENSE $d/tools/bin/wireguard-go-LICENSE
  # single file
  tar -C $d/tools/bin --owner=0 --group=0 -czf $d/tools.tar.gz .
  cp meshlan.py $d; sed "s/macos-aarch64/macos-$2/" packaging/macos.toml > $d/macos.toml
  (cd $d; "$S" -q lift build --use-platform-suffix --dest-dir . macos.toml 2>/dev/null)
  mv $d/meshlan-macos-$2 dist/release/meshlan-macos-$1
  # .app in a .dmg
  mkdir -p $app/Resources; tar -xzf build/tools/py-$2.tar.gz -C $app/Resources
  (cd $app/Resources/python; rm -rf include share lib/tcl* lib/tk* lib/itcl* lib/thread* lib/libtcl* lib/pkgconfig lib/python3.12/site-packages/* \
     lib/python3.12/{test,idlelib,tkinter,ensurepip,turtledemo,lib2to3,pydoc_data} lib/python3.12/lib-dynload/_tkinter* lib/python3.12/config-*)
  cp -r $d/tools/bin meshlan.py README.md $app/Resources; install -m755 packaging/app-open.sh $app/Resources/open.sh
  PYTHONPATH=build/tools/zig python3 -m ziglang cc -target $3-macos.13.0 -Os -o $app/MacOS/meshlan packaging/launcher.c
  cat > $app/Info.plist <<X
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.github.hengne.meshlan</string>
<key>CFBundleName</key><string>meshlan</string>
<key>CFBundleExecutable</key><string>meshlan</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$VERSION</string>
<key>CFBundleVersion</key><string>$VERSION</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
</dict></plist>
X
  [ -z "$RCODESIGN" ] || "$RCODESIGN" sign build/stage/$1/dmg/meshlan.app > $d/sign.log 2>&1 || { tail $d/sign.log; return 1; }
  cp packaging/dmg-readme.txt "$d/dmg/README.txt"
  $POD run --rm --security-opt label=disable -v "$PWD:/src" -w /src localhost/meshlan-build xorriso -as mkisofs -quiet \
    -V meshlan -R -o dist/release/meshlan-macos-$1.dmg $d/dmg 2>&1 | grep -iE 'fail|sorry' && return 1 || true
}
mac arm64 aarch64 aarch64 & M1=$!
mac x86_64 x86_64 x86_64 & M2=$!

cp meshlan.py packaging/windows_main.py packaging/windows.toml build/stage
(cd build/stage; "$S" -q lift build --use-platform-suffix --dest-dir ../../dist/bin windows.toml 2>/dev/null)
$POD run --rm --security-opt label=disable -v "$PWD:/src" -w /src localhost/meshlan-build makensis -V2 -DVERSION="$VERSION" \
  -DEXE=/src/dist/bin/meshlan-windows-x86_64.exe -DREADME=/src/README.md -DOUT=/src/dist/release/meshlan-setup-windows-x86_64.exe packaging/windows.nsi

wait $M1; wait $M2; wait $LINUX
cp dist/bin/meshlan-linux-x86_64 dist/release/
sh_=dist/release/meshlan-install-linux-x86_64.sh
sed "s/@SUM@/$(sha256sum dist/bin/meshlan-linux-x86_64 | cut -d' ' -f1)/; s/@LINES@/$(($(wc -l < packaging/selfextract.sh) + 1))/" packaging/selfextract.sh > $sh_
cat dist/bin/meshlan-linux-x86_64 >> $sh_; chmod 755 $sh_
(cd dist/release; sha256sum -- * > SHA256SUMS; ls -l; cat SHA256SUMS)
