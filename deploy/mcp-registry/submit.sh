#!/usr/bin/env bash
# Opens the Docker MCP Catalog listing PR for NTI.
#
# Needs your own GitHub login, because the CI token cannot create forks:
#   gh auth status   -> should show abisheakp197
#
# Usage: deploy/mcp-registry/submit.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPSTREAM="docker/mcp-registry"
WORK="$(mktemp -d)"

command -v gh >/dev/null || { echo "gh is required: https://cli.github.com" >&2; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "run 'gh auth login' first" >&2; exit 1; }

echo "==> forking $UPSTREAM into $WORK"
cd "$WORK"
gh repo fork "$UPSTREAM" --clone --default-branch-only >/dev/null
cd mcp-registry

git checkout -b add-nti
mkdir -p servers/nti
cp "$HERE/server.yaml" servers/nti/server.yaml

echo "==> committing"
git add servers/nti/server.yaml
git commit -s -m "Add NTI Trust MCP server"

echo "==> pushing"
git push -u origin add-nti

echo "==> opening the pull request"
gh pr create --repo "$UPSTREAM" --base main \
  --title "Add NTI Trust MCP server" \
  --body-file "$HERE/pr-body.md"

echo
echo "Fork left at $WORK/mcp-registry (safe to delete)."
