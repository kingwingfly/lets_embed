#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WEB_DIR="${SCRIPT_DIR}/web"
OUT_DIR="${SCRIPT_DIR}/assets/pkg"

resolve_target_dir() {
  local cli_target_dir=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --)
        break
        ;;
      --target-dir)
        if [[ $# -ge 2 ]]; then
          cli_target_dir="$2"
          shift 2
          continue
        fi
        ;;
      --target-dir=*)
        cli_target_dir="${1#--target-dir=}"
        ;;
    esac
    shift
  done

  if [[ -n "${cli_target_dir}" ]]; then
    printf '%s\n' "${cli_target_dir}"
    return 0
  fi

  local metadata
  metadata="$(cargo metadata --manifest-path "${WEB_DIR}/Cargo.toml" --format-version 1 --no-deps)"
  if command -v node >/dev/null 2>&1; then
    printf '%s' "${metadata}" | node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(0, "utf8")).target_directory)'
  elif command -v python3 >/dev/null 2>&1; then
    printf '%s' "${metadata}" | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])'
  elif command -v jq >/dev/null 2>&1; then
    printf '%s' "${metadata}" | jq -r '.target_directory'
  else
    echo "error: node, python3, or jq is required to parse cargo metadata" >&2
    return 1
  fi
}

mkdir -p "${OUT_DIR}"

cargo build \
  --manifest-path "${WEB_DIR}/Cargo.toml" \
  --target wasm32-unknown-unknown \
  --release \
  "$@"

TARGET_DIR="$(resolve_target_dir "$@")"

wasm-bindgen \
  --target web \
  --no-typescript \
  --out-dir "${OUT_DIR}" \
  --out-name user_worker_web \
  "${TARGET_DIR}/wasm32-unknown-unknown/release/user_worker_web.wasm"

echo "Built user_worker SPA bundle into ${OUT_DIR}"
