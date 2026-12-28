#!/bin/bash
# Builds the downloads into dist/. Needs macOS, for the program that runs on both kinds of Mac.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir dist

build() {
  mkdir -p "dist/$1-$2"
  CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "-s -w" -o "dist/$1-$2/$3" .
  cp LICENSE "dist/$1-$2/LICENSE.txt"
}
build darwin arm64 homecheck
build darwin amd64 homecheck
build windows amd64 homecheck.exe
build linux amd64 homecheck
build linux arm64 homecheck

mkdir dist/mac
lipo -create -output dist/mac/homecheck dist/darwin-arm64/homecheck dist/darwin-amd64/homecheck
codesign --force --sign - --identifier io.github.ajvikram.homecheck dist/mac/homecheck
cp LICENSE dist/mac/LICENSE.txt

mkdir dist/files
(cd dist/mac && zip -qX ../files/homecheck-mac.zip homecheck LICENSE.txt)
(cd dist/windows-amd64 && zip -qX ../files/homecheck-windows.zip homecheck.exe LICENSE.txt)
for arch in amd64 arm64; do
  COPYFILE_DISABLE=1 tar -C "dist/linux-$arch" -czf "dist/files/homecheck-linux-$arch.tar.gz" homecheck LICENSE.txt
done
(cd dist/files && shasum -a 256 homecheck-* > SHA256SUMS.txt)
