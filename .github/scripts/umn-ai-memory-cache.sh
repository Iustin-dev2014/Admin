#!/usr/bin/env bash
# Persistent UMN AI memory storage.
# GitHub Actions cache keys are immutable, so the latest mutable AI state is
# stored on a dedicated, permanent Git branch instead of run-ID cache keys.
set -Eeuo pipefail

MODE="${1:-}"
BRANCH="cache-ai-memory-2027"
LEGACY_BRANCH="cache-ai-memory-2026"
ARCHIVE="cache-ai-memory-2027.tar.zst"
LEGACY_ARCHIVE="cache-ai-memory-2026.tar.zst"
WORKSPACE="${GITHUB_WORKSPACE:-$PWD}"
RUNNER_TEMP="${RUNNER_TEMP:-/tmp}"
STATE_ROOT="$RUNNER_TEMP/umn-ai-memory-branch"
REPO_DIR="$STATE_ROOT/repository"
ARCHIVE_TMP="$STATE_ROOT/$ARCHIVE"
REPOSITORY="${GITHUB_REPOSITORY:-}"
TOKEN="${GITHUB_TOKEN:-}"

if [[ "$MODE" != "restore" && "$MODE" != "save" ]]; then
  echo "Usage: $0 restore|save" >&2
  exit 2
fi
if [[ -z "$REPOSITORY" || -z "$TOKEN" ]]; then
  echo "GITHUB_REPOSITORY and GITHUB_TOKEN are required for persistent AI memory." >&2
  exit 2
fi
mkdir -p "$STATE_ROOT"
if [[ ! -d "$REPO_DIR/.git" ]]; then
  git init "$REPO_DIR" >/dev/null
  git -C "$REPO_DIR" remote add origin "https://github.com/$REPOSITORY.git"
fi
git -C "$REPO_DIR" config user.name "github-actions[bot]"
git -C "$REPO_DIR" config user.email "41898282+github-actions[bot]@users.noreply.github.com"
AUTH_HEADER="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$TOKEN" | base64 | tr -d '\n')"
FETCHED=0
FETCHED_ARCHIVE="$ARCHIVE"
if git -c http.extraheader="$AUTH_HEADER" -C "$REPO_DIR" fetch --no-tags origin "$BRANCH" >/dev/null 2>&1; then
  FETCHED=1
elif git -c http.extraheader="$AUTH_HEADER" -C "$REPO_DIR" fetch --no-tags origin "$LEGACY_BRANCH" >/dev/null 2>&1; then
  FETCHED=1
  FETCHED_ARCHIVE="$LEGACY_ARCHIVE"
  echo "[UMN AI memory] Migrating the last snapshot from legacy branch $LEGACY_BRANCH into $BRANCH."
fi

if [[ "$MODE" == "restore" ]]; then
  if [[ "$FETCHED" -eq 1 ]]; then
    git -C "$REPO_DIR" show "FETCH_HEAD:$FETCHED_ARCHIVE" > "$ARCHIVE_TMP"
    tar --zstd -xf "$ARCHIVE_TMP" -C "$WORKSPACE"
    echo "[UMN AI memory] Restored the latest persistent snapshot from branch $BRANCH."
  else
    echo "[UMN AI memory] No previous snapshot exists on $BRANCH; this is the initial seed."
  fi
  exit 0
fi

if [[ "$FETCHED" -eq 1 ]]; then
  git -C "$REPO_DIR" checkout -B "$BRANCH" FETCH_HEAD >/dev/null
else
  git -C "$REPO_DIR" checkout --orphan "$BRANCH" >/dev/null
fi
paths=(.umn-ai-memory-cache)
for item in database/umn-max-features.sqlite3 database/.umn-max-vault.key; do
  [[ ! -e "$WORKSPACE/$item" ]] || paths+=("$item")
done
tar --zstd -cf "$REPO_DIR/$ARCHIVE" -C "$WORKSPACE" "${paths[@]}"
MARKER="cache-ai-memory-2027.migrated-v2"
git -C "$REPO_DIR" add "$ARCHIVE"
if [[ "${UMN_AI_MEMORY_MIGRATION_CONFIRMED:-false}" == "true" ]]; then
  printf 'schema=1\nmigration=complete\n' > "$REPO_DIR/$MARKER"
  git -C "$REPO_DIR" add "$MARKER"
  echo "[UMN AI memory] Legacy cache migration was explicitly confirmed; the v2 marker will be committed."
else
  echo "[UMN AI memory] Saving the snapshot without marking legacy migration complete."
fi
if git -C "$REPO_DIR" diff --cached --quiet; then
  echo "[UMN AI memory] Persistent snapshot is unchanged; existing history is retained."
  exit 0
fi
git -C "$REPO_DIR" commit -m "Update persistent UMN AI memory snapshot (2027)" >/dev/null
git -c http.extraheader="$AUTH_HEADER" -C "$REPO_DIR" push origin "HEAD:refs/heads/$BRANCH"
echo "[UMN AI memory] Latest snapshot committed to $BRANCH; prior snapshots remain in Git history."
