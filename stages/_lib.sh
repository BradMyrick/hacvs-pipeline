#!/usr/bin/env bash
# Shared runner library for all 14 HACVSP stages.
#
# Every stage runner sources this file and calls `hacvsp_init NN`.
# It requires HACVSP_RUN_ID (written by `hacvsp stage N` before launching the
# container), directs all outputs into artifacts/runs/<run_id>/, marks RUN.json
# running, records every tool invocation in tools.ndjson, and seals RUN.json on
# exit (completed on exit 0, failed on any non-zero exit).
#
# A stage runs in a copy of the pinned commit, mounted as /work (HACVSP_WORK_DIR,
# made by lib/hacvsp/workcopy.py), and writes its own run directory and /scratch
# (HACVSP_SCRATCH_DIR). The client's checkout is mounted read-only, as /target.
# Stage 13 and 14 run without a copy.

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
  # hacvsp_init NN [copy]. A runner that passes `copy` runs tools on the client's
  # sources, so it must have been given the run's copy of them. Without the copy,
  # or without a scratch directory, the runner is refused.
  STAGE_NUM="$1"
  NEEDS_COPY="${2:-}"
  ENG="${ENGAGEMENT_DIR:-/engagement}"
  TARGET="$ENG/target"
  LOG="$ENG/logs"
  # The copy of the pinned commit this stage runs in. Empty for stages that run
  # no tool on the checkout (13 and 14).
  WORK="${HACVSP_WORK_DIR:-}"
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
  if [ "$NEEDS_COPY" = "copy" ] && [ -z "$WORK" ]; then
    fail "HACVSP_WORK_DIR is unset: this stage runs tools on a copy of the checkout and was given none"
  fi
  # Scratch a stage keeps goes to /scratch, outside the copy: the tools compile the
  # copy, and a second copy of the sources inside it would be compiled too.
  SCRATCH="${HACVSP_SCRATCH_DIR:-}"
  if [ "$NEEDS_COPY" = "copy" ] && { [ -z "$SCRATCH" ] || [ ! -d "$SCRATCH" ]; }; then
    fail "HACVSP_SCRATCH_DIR names no directory: this stage keeps scratch outside the copy and was given none"
  fi
  if [ -n "$WORK" ]; then
    # The copy carries a marker with the run it was made for. One made for
    # another run holds another commit's files, and is refused.
    [ -d "$WORK" ] || fail "$WORK is not a directory: this stage has no copy of the checkout to run in"
    _hacvsp_py -c 'import pathlib, sys
from hacvsp import workcopy
try:
    workcopy.check_for_run(pathlib.Path(sys.argv[1]), sys.argv[2])
except Exception as exc:
    print(exc, file=sys.stderr)
    sys.exit(1)' "$WORK" "$HACVSP_RUN_ID" || fail "the copy at $WORK is not this run's work copy"
  fi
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
