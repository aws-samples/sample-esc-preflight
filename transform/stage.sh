#!/bin/sh
# Builds the publishable transformation definitions into transform/build/: each gets its
# SKILL.md, the shared script and, for remediation, the Preflight CLI agent skill as
# references, so the agent skill has one source in skills/preflight-cli/.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out="$here/build"
rm -rf "$out"
for td in esc-readiness-analysis esc-readiness-remediation; do
  mkdir -p "$out/$td/scripts"
  cp "$here/$td/SKILL.md" "$out/$td/SKILL.md"
  cp "$here/scripts/esc_campaign.py" "$out/$td/scripts/"
done
mkdir -p "$out/esc-readiness-remediation/references"
# The agent skill sits next to its references here, so its links lose their folder.
sed 's|](references/|](|g' "$here/../skills/preflight-cli/SKILL.md" > "$out/esc-readiness-remediation/references/preflight-cli-skill.md"
cp "$here/../skills/preflight-cli/references/"*.md "$out/esc-readiness-remediation/references/"
echo "$out"
