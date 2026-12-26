#!/usr/bin/env bash
# One-time reset of reusable runner/service caches for the fresh 2027-01 namespace.
# User-data snapshots are intentionally outside this deletion scope.
set -Eeuo pipefail

MARKER_PATH=".github/cache-reset-2027-01.done"
RESET_LIST="${RUNNER_TEMP:-/tmp}/umn-service-cache-reset.tsv"

if gh api "repos/${GITHUB_REPOSITORY}/contents/$MARKER_PATH" >/dev/null 2>&1; then
  echo "[UMN cache reset] The 2027-01 namespace reset is already complete."
  exit 0
fi

echo "[UMN cache reset] Removing all previous reusable runner/service Actions cache entries."
gh api --paginate "repos/${GITHUB_REPOSITORY}/actions/caches?per_page=100" \
  --jq '.actions_caches[] | select(.key | test("^(cache-|umn-permanent-|Linux-umn-nexora-buildkit-mounts-|umn-nexora-image)")) | [.id, .key] | @tsv' \
  > "$RESET_LIST"
while IFS=  gh api --method DELETE "repos/${GITHUB_REPOSITORY}/actions/caches/$cache_id"
  echo "[UMN cache reset] Deleted: $cache_key"
done < "$RESET_LIST"

# Retire every prior AI-memory branch without reading or importing any content.
branch_list="${RUNNER_TEMP:-/tmp}/umn-ai-memory-branches.txt"
gh api --paginate "repos/${GITHUB_REPOSITORY}/branches?per_page=100" \
  --jq '.[] | select(.name | startswith("cache-ai-memory-") and . != "cache-ai-memory-2027-01") | .name' \
  > "$branch_list"
while IFS= read -r branch_name; do
  [[ -n "$branch_name" ]] || continue
  gh api --method DELETE "repos/${GITHUB_REPOSITORY}/git/refs/heads/$branch_name"
  echo "[UMN cache reset] Retired old AI-memory branch: $branch_name"
done < "$branch_list"

gh api --method PUT "repos/${GITHUB_REPOSITORY}/contents/$MARKER_PATH" \
  -f message="Reset reusable runner/service caches for 2027-01" \
  -f content="$(printf 'reset=complete' | base64 -w0)" \
  -f branch=main

echo "[UMN cache reset] Fresh 2027-01 namespace is ready; no previous cache or memory snapshot was restored."
\t' read -r cache_id cache_key; do
  [[ -n "$cache_id" ]] || continue
  if [[ ! "$cache_id" =~ ^[0-9]+$ ]]; then
    echo "[UMN cache reset] Refusing malformed cache ID: $(printf '%q' "$cache_id")" >&2
    exit 1
  fi
  gh api --method DELETE "repos/${GITHUB_REPOSITORY}/actions/caches/$cache_id"
  echo "[UMN cache reset] Deleted: $cache_key"
done < "$RESET_LIST"

# Retire every prior AI-memory branch without reading or importing any content.
branch_list="${RUNNER_TEMP:-/tmp}/umn-ai-memory-branches.txt"
gh api --paginate "repos/${GITHUB_REPOSITORY}/branches?per_page=100" \
  --jq '.[] | select(.name | startswith("cache-ai-memory-") and . != "cache-ai-memory-2027-01") | .name' \
  > "$branch_list"
while IFS= read -r branch_name; do
  [[ -n "$branch_name" ]] || continue
  gh api --method DELETE "repos/${GITHUB_REPOSITORY}/git/refs/heads/$branch_name"
  echo "[UMN cache reset] Retired old AI-memory branch: $branch_name"
done < "$branch_list"

gh api --method PUT "repos/${GITHUB_REPOSITORY}/contents/$MARKER_PATH" \
  -f message="Reset reusable runner/service caches for 2027-01" \
  -f content="$(printf 'reset=complete' | base64 -w0)" \
  -f branch=main

echo "[UMN cache reset] Fresh 2027-01 namespace is ready; no previous cache or memory snapshot was restored."
