#!/usr/bin/env bash
# Builds a throwaway repository whose commit adds a fake token, plus an allowlist
# that tries to hide it, and checks that the guard's gitleaks call still fails.
# The token is assembled at run time, so this file holds no secret-shaped text.
set -euo pipefail
config="$1"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
git init -q -b main .
git config user.name test
git config user.email test@example.invalid
echo hello > README.md
git add README.md && git commit -q -m base
base=$(git rev-parse HEAD)
prefix="gh""p_"
body=$(head -c 300 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 36)
printf 'token = "%s%s" # gitleaks:allow\n' "$prefix" "$body" > config.py
printf '[allowlist]\npaths = ["config.py"]\n' > .gitleaks.toml
git add config.py .gitleaks.toml && git commit -q -m leak
head=$(git rev-parse HEAD)
if gitleaks git --no-banner --redact --config "$config" --gitleaks-ignore-path "$(dirname "$config")" \
     --ignore-gitleaks-allow --log-opts="$base..$head" . ; then
  echo "FAIL: gitleaks did not report the fake token"
  exit 1
fi
echo "OK: gitleaks reported the fake token"
