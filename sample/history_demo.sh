#!/bin/sh
# Builds a throwaway repo that adds a secret then "removes" it in a later commit,
# then shows scan.py finding it anyway. Nothing here is committed to this repo.
set -e
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

git -C "$dir" init -q -b main
git -C "$dir" -c user.email=demo@example.com -c user.name=demo commit -q --allow-empty -m "init"
echo 'KEY = "AKIAIOSFODNN7EXAMPLE"' > "$dir/config.py"
git -C "$dir" add config.py
git -C "$dir" -c user.email=demo@example.com -c user.name=demo commit -q -m "add key"
echo 'KEY = os.environ["KEY"]' > "$dir/config.py"
git -C "$dir" add config.py
git -C "$dir" -c user.email=demo@example.com -c user.name=demo commit -q -m "remove key, oops too late"

echo "Current config.py (secret is gone from the working tree):"
cat "$dir/config.py"
echo
echo "But scan.py still finds it in history:"
python3 "$(dirname "$0")/../scan.py" "$dir" --no-dependencies
