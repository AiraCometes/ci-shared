#!/bin/sh
# Installs the leak check into a folder: leaks-hook, its rules (leaks.toml), its hooks (gitconfig), and
# Betterleaks, downloaded at the version below and checked against its sha256.
# Usage: install.sh <dir> [<system gitconfig>]
#   On a machine: sudo leaks/install.sh /usr/local/libexec/leaks-hook /etc/gitconfig
#     root then owns the folder, and the system gitconfig includes its hooks (added once), so every
#     repository runs them. To update, pull this repository and run the same line again.
#   In CI: leaks/install.sh "$RUNNER_TEMP/leaks" (leaks/action.yml)
set -eu

BETTERLEAKS_VERSION="1.10.1"
# sha256 of betterleaks_<version>_linux_x64.tar.gz, from the release's checksums.txt.
BETTERLEAKS_SHA256="c174b42d7aa60caf58c0c3e555c0e4bed01fe6b0d99a412bce777b5af4ce913e"

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  echo "usage: install.sh <dir> [<system gitconfig>]" >&2
  exit 2
fi
[ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || {
  echo "install.sh: only Linux x86_64 is supported" >&2
  exit 1
}
src=$(cd "$(dirname "$0")" && pwd)
case $1 in
/*) dir=$1 ;;
*) dir=$(pwd)/$1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tarball=betterleaks_${BETTERLEAKS_VERSION}_linux_x64.tar.gz
curl -fsSL -o "$tmp/$tarball" \
  "https://github.com/betterleaks/betterleaks/releases/download/v$BETTERLEAKS_VERSION/$tarball"
echo "$BETTERLEAKS_SHA256  $tmp/$tarball" | sha256sum -c --quiet - || {
  echo "install.sh: $tarball does not match its sha256; nothing installed" >&2
  exit 1
}
tar -xzf "$tmp/$tarball" -C "$tmp" betterleaks

mkdir -p "$dir"
chmod 0755 "$dir"
install -m 0755 "$tmp/betterleaks" "$dir/betterleaks"
install -m 0755 "$src/leaks-hook" "$dir/leaks-hook"
install -m 0644 "$src/leaks.toml" "$dir/leaks.toml"
sed "s|/usr/local/libexec/leaks-hook|$dir|g" "$src/gitconfig" >"$tmp/gitconfig"
install -m 0644 "$tmp/gitconfig" "$dir/gitconfig"

if [ $# -eq 2 ]; then
  if ! git config --file "$2" --get-all include.path | grep -qxF "$dir/gitconfig"; then
    git config --file "$2" --add include.path "$dir/gitconfig"
  fi
fi
echo "install.sh: leak check installed in $dir${2:+, included from $2}"
