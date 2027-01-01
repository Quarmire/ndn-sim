#!/usr/bin/env bash
# Tier-1 interop conformance: run the ndn-sim wire suite against REAL foreign
# forwarders (ndnd in Go, NFD in C++).
#
# Usage:
#   testbed/interop.sh [--strict]
#   NDND_BIN=/path/ndnd NFD_BIN=/path/nfd testbed/interop.sh
#   NDND_SRC=/path/ndnd-repo testbed/interop.sh
set -euo pipefail
cd "$(dirname "$0")/.."

STRICT="${STRICT_SKIP:-0}"
for arg in "$@"; do
  case "$arg" in
    --strict) STRICT=1 ;;
    -h|--help)
      echo "usage: $0 [--strict]"
      exit 0
      ;;
    *)
      echo "interop: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

# ── ndnd (required: located from NDND_BIN, PATH, /tmp/ndnd, or built from NDND_SRC) ──
if [[ -n "${NDND_BIN:-}" && -x "${NDND_BIN}" ]]; then
  :
elif command -v ndnd >/dev/null 2>&1; then
  NDND_BIN="$(command -v ndnd)"
elif [[ -x /tmp/ndnd ]]; then
  NDND_BIN=/tmp/ndnd
elif [[ -n "${NDND_SRC:-}" && -d "$NDND_SRC" ]] && command -v go >/dev/null 2>&1; then
  echo "interop: building ndnd from $NDND_SRC ..."
  (cd "$NDND_SRC" && go build -o /tmp/ndnd ./cmd/ndnd)
  NDND_BIN=/tmp/ndnd
else
  echo "interop: no ndnd binary found. Install ndnd on PATH, set NDND_BIN, or set NDND_SRC." >&2
  exit 1
fi
echo "interop: ndnd = $NDND_BIN ($($NDND_BIN --version 2>/dev/null || true))"
NDND_BIN="$NDND_BIN" cargo test -p ndn-sim --test suite -- interop_ndnd --ignored --nocapture

# ── NFD (optional unless --strict / STRICT_SKIP=1) ───────────────────────────────────
if [[ -z "${NFD_BIN:-}" ]] && command -v nfd >/dev/null 2>&1; then
  NFD_BIN="$(command -v nfd)"
fi

if [[ -n "${NFD_BIN:-}" && -x "${NFD_BIN}" ]]; then
  echo "interop: NFD = $NFD_BIN"
  if [[ -n "${NDN_CXX_LIB:-}" ]]; then
    NFD_BIN="$NFD_BIN" NDN_CXX_LIB="$NDN_CXX_LIB" \
      cargo test -p ndn-sim --test suite -- interop_nfd --ignored --nocapture
  else
    NFD_BIN="$NFD_BIN" \
      cargo test -p ndn-sim --test suite -- interop_nfd --ignored --nocapture
  fi
elif [[ "$STRICT" == "1" ]]; then
  echo "interop: NFD not found and --strict/STRICT_SKIP=1 is set" >&2
  exit 1
else
  echo "interop: NFD not found (install nfd on PATH or set NFD_BIN) — skipping NFD suite"
fi
