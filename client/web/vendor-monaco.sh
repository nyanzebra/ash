#!/bin/sh
# Re-creates client/web/monaco/ from the Monaco Editor package on npm: only
# what `require(["vs/index"])` loads, plus the editor worker, gzipped (the
# server sends them as they are, with Content-Encoding: gzip). No CDN is used
# when the page runs. Usage: sh client/web/vendor-monaco.sh
set -eu

VERSION=0.58.0
# `dist.integrity` of the tarball, from the npm registry
INTEGRITY="sha512-Lj5hlfT4zdM5GSG9VxTHslWnwibGBvO6d9Mq/+9zmb1CkTZnib4+uAZUKl1zg+tMHRgY2OGax6hHKZNBtldR1g=="

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -sSLf -o "$work/m.tgz" "https://registry.npmjs.org/monaco-editor/-/monaco-editor-$VERSION.tgz"
got="sha512-$(openssl dgst -sha512 -binary "$work/m.tgz" | openssl base64 -A)"
[ "$got" = "$INTEGRITY" ] || { echo "the package is not the one expected: $got" >&2; exit 1; }
tar -xzf "$work/m.tgz" -C "$work"

src="$work/package/min/vs"
out="$here/monaco"
rm -rf "$out"
mkdir -p "$out/vs/editor" "$out/vs/basic-languages" "$out/vs/assets"
for f in loader.js index.js editor-*.js toggleHighContrast-*.js index-*.js \
    monaco.contribution-*.js basic-languages/monaco.contribution.js \
    editor/editor.main.css assets/editor.worker-*.js; do
    for path in "$src"/$f; do
        rel=${path#"$src"/}
        gzip -9nc "$path" > "$out/vs/$rel.gz"
    done
done
cp "$work/package/LICENSE" "$out/LICENSE"
echo "Monaco Editor $VERSION (MIT, see LICENSE), from the npm package, gzipped." > "$out/README"
(cd "$out" && find . -type f | sort | xargs ls -l)
