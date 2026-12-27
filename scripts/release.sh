#!/bin/sh
# Builds the files of a release into dist/. Usage: scripts/release.sh v0.5.0
set -eu
cd "$(dirname "$0")/.."
have="v$(go run ./cmd/sablewarden version)"
if [ "$1" != "$have" ]; then
	echo "tag $1 does not match the version in the code, $have" >&2
	exit 1
fi
mkdir dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
	os=${target%/*} arch=${target#*/}
	dir=$(mktemp -d)
	bin=sablewarden
	[ "$os" = windows ] && bin=sablewarden.exe
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o "$dir/$bin" ./cmd/sablewarden
	cp LICENSE NOTICE README.md README.pl.md config.example.json "$dir"
	mkdir "$dir/font-licenses"
	cp internal/panel/fonts/*.txt "$dir/font-licenses"
	# No version in the name, so the link to the latest release never changes.
	if [ "$os" = windows ]; then
		(cd "$dir" && zip -qr - .) >"dist/sablewarden_${os}_$arch.zip"
	else
		tar -C "$dir" --owner=0 --group=0 -czf "dist/sablewarden_${os}_$arch.tar.gz" .
	fi
	rm -r "$dir"
done
cd dist
sha256sum sablewarden_* >checksums.txt
