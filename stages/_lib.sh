#!/usr/bin/env bash
# Shared runner library for all 14 HACVSP stages.
#
# Every stage runner sources this file and calls `hacvsp_init NN`.
# It requires HACVSP_RUN_ID (written by `hacvsp stage N` before launching the
# container), directs all outputs into artifacts/runs/<run_id>/, marks RUN.json
# running, records every tool invocation in tools.ndjson, and seals RUN.json on
# exit (completed on exit 0, failed on any non-zero exit).

set -uo pipefail
umask 0000

PIPELINE="${PIPELINE_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
_HACVSP_SEALED=0
STAGE_NUM="00"

note() { echo "[stage-${STAGE_NUM}] $*"; }

fail() {
  local msg="[stage-${STAGE_NUM}] FAIL: $*"
  echo "$msg" >&2
  if [ -n "${RUN_DIR:-}" ] && [ -d "${RUN_DIR}" ]; then
    echo "$msg" >> "${RUN_DIR}/stage-${STAGE_NUM}-failures.txt"
  fi
  exit 1
}

_hacvsp_py() {
  PYTHONPATH="${PIPELINE}/lib${PYTHONPATH:+:$PYTHONPATH}" python3 -B "$@"
}

_hacvsp_on_exit() {
  local rc=$?
  if [ "${_HACVSP_SEALED:-0}" -eq 0 ] && [ -n "${RUN_DIR:-}" ] && [ -f "${RUN_DIR}/RUN.json" ]; then
    _HACVSP_SEALED=1
    if [ "$rc" -eq 0 ]; then
      _hacvsp_py -c 'import pathlib, sys; from hacvsp import evidence; evidence.seal(pathlib.Path(sys.argv[1]))' "$RUN_DIR" || rc=1
    else
      _hacvsp_py -c 'import pathlib, sys; from hacvsp import evidence; evidence.seal_failed(pathlib.Path(sys.argv[1]))' "$RUN_DIR" || true
    fi
  fi
  exit "$rc"
}

hacvsp_init() {
  STAGE_NUM="$1"
  ENG="${ENGAGEMENT_DIR:-/engagement}"
  TARGET="$ENG/target"
  LOG="$ENG/logs"
  if [ -z "${HACVSP_RUN_ID:-}" ]; then
    echo "[stage-${STAGE_NUM}] FAIL: HACVSP_RUN_ID is unset; launch via hacvsp stage" >&2
    exit 1
  fi
  RUN_DIR="${HACVSP_RUN_DIR:-$ENG/artifacts/runs/$HACVSP_RUN_ID}"
  ART="$RUN_DIR"
  TOOLS_LOG="$RUN_DIR/tools.ndjson"
  if [ ! -f "$RUN_DIR/RUN.json" ]; then
    echo "[stage-${STAGE_NUM}] FAIL: missing $RUN_DIR/RUN.json" >&2
    exit 1
  fi
  mkdir -p "$RUN_DIR" "$LOG"
  trap _hacvsp_on_exit EXIT
  _hacvsp_py -c 'import pathlib, sys; from hacvsp import evidence; evidence.mark_running(pathlib.Path(sys.argv[1]))' "$RUN_DIR" \
    || fail "could not mark RUN.json running"
}

record_tool() {
  local name="$1" code="$2" seconds="$3" tolerated="$4" reason="$5"
  _hacvsp_py - "$TOOLS_LOG" "$name" "$code" "$seconds" "$tolerated" "$reason" <<'PY'
import json, sys
path, name, code, sec, tol, reason = sys.argv[1:7]
rec = {
    "name": name,
    "exit": int(code),
    "seconds": round(float(sec), 3),
    "tolerated": tol == "true",
    "reason": reason if tol == "true" else "",
}
with open(path, "a") as f:
    f.write(json.dumps(rec, sort_keys=True) + "\n")
PY
}

_run_tool_impl() {
  local name="$1" tol="$2" reason="$3"
  shift 3
  local t0 t1 rc elapsed
  t0="$(_hacvsp_py -c 'import time; print(time.monotonic())')"
  "$@"
  rc=$?
  t1="$(_hacvsp_py -c 'import time; print(time.monotonic())')"
  elapsed="$(_hacvsp_py -c 'import sys; print(max(0.0, float(sys.argv[2]) - float(sys.argv[1])))' "$t0" "$t1")"
  if [ "$rc" -eq 0 ]; then
    record_tool "$name" "$rc" "$elapsed" "false" ""
  else
    record_tool "$name" "$rc" "$elapsed" "$tol" "$reason"
  fi
  return "$rc"
}

run_tool() {
  local name="$1"; shift
  _run_tool_impl "$name" "false" "" "$@"
}

run_tool_tolerate() {
  local name="$1" reason="$2"; shift 2
  _run_tool_impl "$name" "true" "$reason" "$@"
}

record_command() {
  local out="$1"; shift
  mkdir -p "$(dirname "$out")"
  _hacvsp_py - "$out" "$@" <<'PY'
import json, pathlib, sys
pathlib.Path(sys.argv[1]).write_text(json.dumps(sys.argv[2:]) + "\n")
PY
}

rotate_dir() {
  local target="$1"
  if [ ! -e "$target" ]; then
    return 0
  fi
  local stamp dest n
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  dest="${target}.${stamp}"
  n=1
  while [ -e "$dest" ]; do
    dest="${target}.${stamp}.${n}"
    n=$((n + 1))
  done
  mv "$target" "$dest"
}

suite_has_tests() {
  # Whether a test suite directory holds at least one forge test file (*.t.sol).
  # A directory that holds only a README holds no suite: the scaffold ships
  # test/differential/README.md, and on 2026-12-14 the Stage 7 runner took it for one.
  local dir="$1"
  [ -d "$dir" ] || return 1
  [ -n "$(find "$dir" -type f -name '*.t.sol' -print -quit 2>/dev/null)" ]
}

remappings_for() {
  # The remappings of a project whose target directory exists, one per line.
  # gambit 1.0.6 stops in repair_remapping on a remapping whose target is missing,
  # and a remappings.txt often names optional libraries. Each remapping left out
  # is named on stderr, so that the log says what the tools were not given.
  local file="$1" line target
  [ -f "$file" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    target="${line##*=}"
    if [ -d "$target" ]; then
      printf '%s\n' "$line"
    else
      echo "[stage-${STAGE_NUM}] remapping left out, its target is not in the checkout: $line" >&2
    fi
  done < "$file"
}
