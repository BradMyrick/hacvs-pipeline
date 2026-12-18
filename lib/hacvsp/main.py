"""hacvsp: the pipeline CLI.

Commands:
  init NAME [--dir DIR]            scaffold a pipeline-compliant Foundry project
  audit REPO [--commit SHA] [--name SLUG]
                                   bootstrap an engagement (clone + intake)
  stage N --engagement SLUG [--detach] [--force]
                                   run stage N runner in its pinned container,
                                   then evaluate its gate -> binary verdict
  gate N --engagement SLUG [--run ID]
                                    re-evaluate a stage gate against one run
  status [--engagement SLUG]       gate ledger table + cadence rollup
  logs N --engagement SLUG         follow a (detached) stage log
  doctor [--allow-unpinned] [--allow-missing-images]
                                   check the host before a stage: docker, pins, image
                                   digests, cast, and the uid the containers write as
  sign ratifications|signoff|bundle --engagement SLUG --wallet W [--account NAME]
                                   the reviewer signs: EIP-712 through cast, on a
                                   Ledger, a Trezor, a browser wallet or a keystore
  verify                           the spec audits the pipeline (SPEC.json concordance)
  brand                            the retired words, and where they still are
  gates                            emit derived gates.json
  report --engagement SLUG         render AUDIT_REPORT.md draft from ledger
  list                             list engagements
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from . import __version__, brand, docker, engagement as eng_mod, evidence, gatecore, ledger, sig, spec
from . import signing, workcopy


def die(msg: str, code: int = 1) -> None:
    print(f"!! {msg}", file=sys.stderr)
    raise SystemExit(code)


# ---------------------------------------------------------------- commands --

def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def scaffold_compiler() -> tuple[str, str]:
    """(solc_version, the pragma range) a scaffold is written with, both from the pin: the
    default compiler, and from the oldest compiler carried to below the next minor line of
    the newest. The owner ruled on 2026-12-14 that docker/pins.env is the one place that
    names them, so that adding a compiler there is all it takes for a new scaffold to admit it."""
    carried = [c["version"] for c in spec.compilers()]
    major, minor, _ = max(carried, key=_version_key).split(".")
    return carried[0], f">={min(carried, key=_version_key)} <{major}.{int(minor) + 1}.0"


def cmd_init(args) -> None:
    tpl = spec.REPO_ROOT / "templates" / "workstation"
    if not tpl.is_dir():
        die("templates/workstation missing")
    dest = Path(args.dir or args.name).resolve()
    if dest.exists():
        die(f"destination already exists: {dest}")
    subprocess.run(["cp", "-r", str(tpl), str(dest)], check=True)
    subprocess.run(["git", "init", "-q", str(dest)], check=True)
    # The compiler the scaffold builds with, and the compilers its sources admit, come
    # from the pin, not from the template's text.
    default, span = scaffold_compiler()
    toml = dest / "foundry.toml"
    toml.write_text(re.sub(r'(?m)^solc_version = "[^"]*"$', f'solc_version = "{default}"',
                           toml.read_text()))
    for path in sorted(dest.rglob("*.sol")):
        path.write_text(re.sub(r"(?m)^pragma solidity [^;]*;", f"pragma solidity {span};",
                               path.read_text()))
    print(f"==> pipeline-compliant Foundry scaffold created at {dest}")
    print("    next: add contracts under src/, wire test/* suites, commit,")
    print("    then audit via: hacvsp audit <repo> (or the /audit command)")


def cmd_audit(args) -> None:
    name = args.name or Path(args.repo.rstrip("/")).name
    eng_mod.create(name, args.repo, args.commit, subdir=args.subdir)
    # The engagement is made: on a host where the containers write as another uid,
    # this is the moment to say what the stages will need there.
    try:
        hint = docker.host_hint()
    except Exception:  # noqa: BLE001 - a hint never stops an engagement being made
        hint = None
    if hint:
        print(hint)


def _gate_eval(eng_dir: Path, n: int, run_id: str | None = None) -> dict:
    """Evaluate stage n in process against one run. Fail-closed on any error."""
    try:
        return gatecore.evaluate_engagement(eng_dir, n, run_id).to_dict()
    except Exception as exc:  # noqa: BLE001 - fail-closed by design
        return {"decision": "NO_GO", "failures": [f"gate evaluator error: {exc!r}"]}


def _check_ordering(eng_dir: Path, n: int, force: bool) -> None:
    cadence = spec.stage_by_order(n)["cadence"]
    led = ledger.load(eng_dir)
    for prior in spec.cadence_stages(cadence):
        if prior >= n:
            break
        v = ledger.latest(led, prior)
        if v is None or v["decision"] != "GO":
            if force:
                print(f"!! --force: running stage {n} despite stage {prior} "
                      f"{'missing' if v is None else 'NO_GO'} (recorded in verdict)")
                return
            die(f"stage {prior} is {'not yet run' if v is None else 'NO_GO'}: "
                f"fix that first or use --force (fail-closed ordering)")


def _int_env(key: str) -> int:
    raw = os.environ[key].strip()
    if not raw.isdigit():
        die(f"{key} must be a non-negative integer, got {os.environ[key]!r}")
    return int(raw)


def _stage_params(n: int) -> dict:
    params: dict = {}
    if n == 9:
        # A full run records its limit too: 0 is every mutant, the runner's own
        # convention and what the gate's hand-written evidence holds. Until
        # 2026-12-15 nothing was recorded when the shell set no cap, and the gate
        # refused every full run with "params.mutation_limit is None, not a count".
        params["mutation_limit"] = (_int_env("HACVSP_MUTATION_LIMIT")
                                    if os.environ.get("HACVSP_MUTATION_LIMIT") else 0)
    if n == 10:
        for env_key, param_key in (("HACVSP_INV_RUNS", "inv_runs"), ("HACVSP_INV_DEPTH", "inv_depth")):
            if os.environ.get(env_key):
                params[param_key] = _int_env(env_key)
    return params


def cmd_stage(args) -> None:
    n = args.stage
    eng_dir = eng_mod.path(args.engagement)
    _check_ordering(eng_dir, n, args.force)

    if not args.no_doctor:
        failures = docker.doctor(
            allow_unpinned=args.allow_unpinned, allow_missing_images=False
        )
        if failures:
            die("doctor failed (fail-closed): " + "; ".join(failures))

    try:
        before = evidence.target_state(eng_dir)
    except evidence.EvidenceError as exc:
        die(f"cannot read client checkout state before stage {n}: {exc}")

    # Before any run record is made: can this stage's container write in the engagement?
    who, _ = docker.container_identity()
    blocked = docker.stage_directories(eng_dir, n, who)
    if blocked:
        die(f"stage {n} cannot write in this engagement on this host: "
            + "; ".join(docker.why_blocked(path, write) for path, write in blocked)
            + ". Run: chmod a+rwX " + " ".join(docker.shown(path) for path, _ in blocked))

    allow = []
    if args.allow_unpinned:
        allow.append("allow-unpinned")
    if args.no_doctor:
        allow.append("no-doctor")
    if args.force:
        allow.append("force")

    try:
        spec.compilers()
    except ValueError as exc:
        die(f"docker/pins.env does not name the compilers the tools image carries whole: {exc}")

    meta = evidence.start(
        eng_dir, n,
        commit=before["commit"],
        tree_clean=before["clean"],
        profile="audit",
        mode="enforce",
        params=_stage_params(n),
        allow=allow,
        detach=args.detach,
        ignored_before=evidence.ignored_digest(before["ignored"]) if "ignored" in before else None,
    )
    run_id = meta["run_id"]

    if n in evidence.WORK_STAGES:
        # The stage runs in a copy of the pinned commit. The checkout is read-only.
        try:
            work = workcopy.materialize(eng_dir, run_id, before["commit"])
        except evidence.EvidenceError as exc:
            evidence.finalize(eng_dir, run_id, runner_exit=None, tree_clean_after=None)
            die(f"stage {n} did not start: {exc}")
        evidence.record_work(eng_dir, run_id, work)
        at = f", its directory {work['target_dir']}" if work.get("target_dir") else ""
        print(f"    work copy: {work['path']}{at}, {work['files']} file(s), by {work['method']}")

    try:
        rc, _ = docker.run_stage(eng_dir, n, run_id=run_id, detach=args.detach)
    except evidence.EvidenceError as exc:
        evidence.finalize(eng_dir, run_id, runner_exit=None, tree_clean_after=None)
        die(f"stage {n} did not start: {exc}")
    if args.detach:
        if rc != 0:
            evidence.finalize(eng_dir, run_id, runner_exit=rc, tree_clean_after=None)
            raise SystemExit(1)
        print("==> detached; when the run completes, evaluate with:")
        print(f"    hacvsp gate {n} --engagement {args.engagement} --run {run_id}")
        return

    try:
        after = evidence.target_state(eng_dir)
    except evidence.EvidenceError:
        after = None
    changes = evidence.checkout_changes(before, after)
    evidence.finalize(eng_dir, run_id, runner_exit=rc, tree_clean_after=not changes, changes=changes)

    verdict = _gate_eval(eng_dir, n, run_id)
    if verdict["decision"] == "GO":
        evidence.publish(evidence.open_run(eng_dir, n, run_id))
    run_meta = evidence.load_meta(eng_dir, run_id)
    record = ledger.build_record(
        eng_dir, n, verdict, run_meta=run_meta, runner_exit=rc, forced=args.force,
    )
    led = ledger.append(eng_dir, record)
    print(ledger.render_table(led))
    if record["decision"] != "GO":
        raise SystemExit(1)


def cmd_gate(args) -> None:
    eng_dir = eng_mod.path(args.engagement)
    n = args.stage
    run_id = args.run or evidence.latest_run_id(eng_dir, n)
    run_meta = None
    if run_id:
        evidence.refresh(eng_dir, run_id)
        try:
            run_meta = evidence.load_meta(eng_dir, run_id)
        except evidence.EvidenceError:
            run_meta = None
    verdict = _gate_eval(eng_dir, n, run_id)
    if verdict["decision"] == "GO" and run_id:
        evidence.publish(evidence.open_run(eng_dir, n, run_id))
    record = ledger.build_record(eng_dir, n, verdict, run_meta=run_meta)
    if not run_id:
        print(f"!! no run recorded for stage {n}. Run it first: "
              f"hacvsp stage {n} --engagement {args.engagement}", file=sys.stderr)
    led = ledger.append(eng_dir, record)
    print(ledger.render_table(led))
    if record["decision"] != "GO":
        raise SystemExit(1)


def cmd_import_legacy(args) -> None:
    eng_dir = eng_mod.path(args.engagement)
    stages = [args.stage] if args.stage is not None else [s["order"] for s in spec.stages()]
    for n in stages:
        try:
            meta = evidence.import_legacy(eng_dir, n)
        except evidence.EvidenceError as exc:
            die(f"import-legacy stage {n} failed: {exc}")
        verdict = _gate_eval(eng_dir, n, meta["run_id"])
        print(f"stage {n:02d} ({meta['run_id']}): {verdict['decision']} "
              f"(failures={len(verdict.get('failures', []))}, dry_run={len(verdict.get('dry_run', []))})")
        for fail_msg in verdict.get("failures", [])[:5]:
            print(f"  - {fail_msg}")


def cmd_status(args) -> None:
    if args.engagement:
        dirs = [eng_mod.path(args.engagement)]
    else:
        slugs = eng_mod.list_engagements()
        if not slugs:
            if args.json:
                print(json.dumps([]))
            else:
                print("no engagements (create one: hacvsp audit <repo>)")
            return
        dirs = [eng_mod.path(s) for s in slugs]
    if args.json:
        payload = ledger.status_data(dirs[0]) if args.engagement else [ledger.status_data(d) for d in dirs]
        print(json.dumps(payload, indent=2))
        return
    for d in dirs:
        led = ledger.load(d)
        print(f"\n== engagement: {d.name} (target @ {ledger.target_commit(d)})")
        print(ledger.render_table(led))


def cmd_doctor(args) -> None:
    failures = docker.doctor(
        allow_unpinned=args.allow_unpinned,
        allow_missing_images=args.allow_missing_images,
    )
    if failures:
        print("DOCTOR: NO_GO")
        for f in failures:
            print(f"  - {f}")
        raise SystemExit(1)
    if args.allow_missing_images:
        # The image checks were skipped, so say only what was checked.
        print("DOCTOR: GO for a build: pins frozen, docker reachable, cast "
              f"{sig.pinned_cast()} found. The images were not checked (--allow-missing-images)")
    else:
        print("DOCTOR: GO: pinned toolchain verified "
              f"(image digests match, cast {sig.pinned_cast()})")
    return


def cmd_sign(args) -> None:
    """The reviewer signs. This hands the typed data to `cast wallet sign` with the
    reviewer's wallet. Nothing here can sign without the reviewer."""
    raise SystemExit(signing.run(args.engagement, args.what, args.wallet, args.account))


def cmd_verify(args) -> None:
    not_checked: list[str] = []
    failures = spec.verify_concordance(not_checked)
    if failures:
        print("VERIFY: NO_GO: pipeline drifted from SPEC.json")
        for f in failures:
            print(f"  - {f}")
        raise SystemExit(1)
    print(f"VERIFY: GO: implementation matches SPEC.json "
          f"({len(spec.stages())} stages, all gates/artifacts/pins concordant)")
    for f in not_checked:
        print(f"  not checked here: {f}")


def cmd_brand(args) -> None:
    raise SystemExit(brand.report(brand.scan()))


def cmd_gates(args) -> None:
    print(json.dumps({"version": spec.load_spec()["version"],
                      "gates": spec.derive_gates()}, indent=2))


def cmd_logs(args) -> None:
    eng_dir = eng_mod.path(args.engagement)
    raise SystemExit(docker.follow_logs(eng_dir, args.stage))


def cmd_report(args) -> None:
    from .report import render_draft
    eng_dir = eng_mod.path(args.engagement)
    out = render_draft(eng_dir)
    print(f"==> draft rendered: {out}")


def cmd_acks(args) -> None:
    """`hacvsp acks`: the engagement's AiWrangler trail, written where the sign-off binds it."""
    from . import acks
    try:
        eng_dir = eng_mod.path(args.engagement)
        path, doc = acks.write(eng_dir)
    except (OSError, ValueError, evidence.EvidenceError) as exc:
        die(str(exc))
    print(f"==> wrote {path.relative_to(eng_dir)} from {doc['ledger']} for {eng_dir.name}")
    reference = doc["reference"]
    if reference is None:
        print("!! the ledger holds no check. Run wrangler_check on the engagement's work first: "
              "the sign-off binds this file's digest")
        return
    examined = "none, the semantic battery did not run" if reference["examined"] is None else reference["examined"]
    open_ = doc["open"]
    print(f"    latest check: {reference['ts']}, {reference['action']}, "
          f"{len(reference['files'])} file(s) listed, files examined: {examined}")
    if reference["overrides_active"]:
        print("!! that check ran with runtime overrides active")
    print(f"    open on it after the acknowledgements: block {open_['block']}, "
          f"review {open_['review']}, human {open_['human']}")
    allowed, config = doc["egress"]["allowed_by_client"], doc["egress"]["config"]
    said = "unsaid, as there is no config of its own" if config is None else ("on" if config else "off")
    print(f"    third-party egress: {'allowed by the client' if allowed else 'not allowed by the client'}; "
          f"the engagement's AiWrangler config has it {said}")
    if config is None:
        print(f"!! the engagement has no {acks.CONFIG} of its own. A check run here loads a config "
              "from above it and records to that other corpus's ledger, not this one. "
              "`hacvsp corpus --engagement <slug>` writes one")
    elif config != allowed:
        print(f"!! {acks.CONFIG} has egress {said} and engagement.json says the client "
              f"{'allowed' if allowed else 'did not allow'} it. `hacvsp corpus` writes the config "
              "from engagement.json")
    if not doc["agent_triage"]:
        print("    applicability.agent_triage is false in engagement.json")


def cmd_corpus(args) -> None:
    """`hacvsp corpus`: the engagement's AiWrangler config and corpus, from its own files."""
    from . import acks, aiwrangler
    try:
        eng_dir = eng_mod.path(args.engagement)
        written = aiwrangler.write(eng_dir)
    except (OSError, ValueError, KeyError, TypeError, evidence.EvidenceError) as exc:
        die(str(exc))
    print(f"==> wrote {', '.join(p.relative_to(eng_dir).as_posix() for p in written)}")
    print(f"    third-party egress: "
          f"{'allowed' if acks.permission(eng_dir) else 'not allowed'} by the client, and the config says so")
    print("    a check reads what is uncommitted, so run this before a check, not after it")


def cmd_repin(args) -> None:
    eng_mod.repin(args.engagement, args.commit)


def cmd_fleet(args) -> None:
    from . import insights
    data = insights.fleet_data()
    if args.json:
        print(json.dumps(data, indent=2)); return
    for e in data:
        print(f"{e['slug']:<20} PR:{e['pr_tier']:<6} REL:{e['release_tier']:<6} "
              f"{e['stages_go']}G/{e['stages_nogo']}N/{e['stages_pending']}P  {e['last_activity']}")


def cmd_findings(args) -> None:
    """`hacvsp findings`: the triage inbox, from the engagement's sealed runs."""
    from . import findings
    try:
        eng_dir = eng_mod.path(args.engagement)
        items = findings.inbox(eng_dir)
    except (OSError, ValueError, KeyError, TypeError, evidence.EvidenceError) as exc:
        die(str(exc))
    if args.json:
        print(json.dumps(items, indent=2)); return
    if not items:
        print("(inbox empty: nothing open in the engagement's latest sealed runs)")
    for row in items:
        print(findings.line(row))


def cmd_register(args) -> None:
    """`hacvsp register`: every finding the engagement's sealed runs hold, with its status."""
    from . import findings
    try:
        eng_dir = eng_mod.path(args.engagement)
        rows = findings.register(eng_dir)
    except (OSError, ValueError, KeyError, TypeError, evidence.EvidenceError) as exc:
        die(str(exc))
    if args.json:
        print(json.dumps(rows, indent=2)); return
    print(f"the findings of {eng_dir.name}, from its sealed runs:")
    print("  open: nothing in governance/ names it. entered: a suppression or an exception names it "
          "(ratification is Stage 13's). fixed: seen in an earlier run and gone in the latest.")
    for row in rows:
        print(findings.line(row))
    if not rows:
        print("(no findings recorded)")


def cmd_pending(args) -> None:
    from . import insights
    p = insights.pending_data(args.engagement)
    if args.json:
        print(json.dumps(p, indent=2)); return
    print(json.dumps(p, indent=2))


def cmd_ui(args) -> None:
    from .ui.server import serve
    if args.bind not in ("127.0.0.1", "localhost", "::1"):
        print("!! WARNING: binding off-localhost exposes audit evidence and sign actions")
    serve(port=args.port, bind=args.bind)


def cmd_list(args) -> None:
    for s in eng_mod.list_engagements():
        print(s)


# -------------------------------------------------------------------- main --

def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="hacvsp", description=__doc__)
    p.add_argument("--version", action="version", version=f"hacvsp {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("init", help="scaffold a pipeline-compliant Foundry project")
    sp.add_argument("name")
    sp.add_argument("--dir")
    sp.set_defaults(fn=cmd_init)

    sp = sub.add_parser("audit", help="bootstrap an engagement for a repo")
    sp.add_argument("repo")
    sp.add_argument("--commit")
    sp.add_argument("--name")
    sp.add_argument("--subdir", default=None,
                    help="monorepo path to the Foundry root, e.g. contracts/")
    sp.set_defaults(fn=cmd_audit)

    sp = sub.add_parser("stage", help="run stage N + gate")
    sp.add_argument("stage", type=int)
    sp.add_argument("--engagement", required=True)
    sp.add_argument("--detach", action="store_true")
    sp.add_argument("--force", action="store_true")
    sp.add_argument("--no-doctor", action="store_true")
    sp.add_argument("--allow-unpinned", action="store_true")
    sp.set_defaults(fn=cmd_stage)

    sp = sub.add_parser("gate", help="re-evaluate stage N gate against one run")
    sp.add_argument("stage", type=int)
    sp.add_argument("--engagement", required=True)
    sp.add_argument("--run", default=None,
                    help="run id. Defaults to the latest run of this stage.")
    sp.set_defaults(fn=cmd_gate)

    sp = sub.add_parser("status", help="gate ledger status (--json)")
    sp.add_argument("--engagement")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_status)

    sp = sub.add_parser("doctor", help="fail-closed environment check")
    sp.add_argument("--allow-unpinned", action="store_true")
    sp.add_argument("--allow-missing-images", action="store_true")
    sp.set_defaults(fn=cmd_doctor)

    sp = sub.add_parser("sign",
                        help="sign an engagement's ratifications, sign-off, or bundle with a wallet")
    sp.add_argument("what", choices=list(signing.WHAT))
    sp.add_argument("--engagement", required=True)
    sp.add_argument("--wallet", required=True, choices=list(signing.WALLETS),
                    help="ledger, trezor, browser, or account: a keystore under "
                         "~/.foundry/keystores, named with --account")
    sp.add_argument("--account", default=None,
                    help="the keystore's name, with --wallet account")
    sp.set_defaults(fn=cmd_sign)

    sp = sub.add_parser("verify", help="pipeline <-> SPEC.json concordance")
    sp.set_defaults(fn=cmd_verify)

    sp = sub.add_parser("brand", help="the retired words, and where they still are")
    sp.set_defaults(fn=cmd_brand)

    sp = sub.add_parser("gates", help="emit derived gates.json")
    sp.set_defaults(fn=cmd_gates)

    sp = sub.add_parser("logs", help="follow stage log")
    sp.add_argument("stage", type=int)
    sp.add_argument("--engagement", required=True)
    sp.set_defaults(fn=cmd_logs)

    sp = sub.add_parser("report", help="render AUDIT_REPORT.md draft")
    sp.add_argument("--engagement", required=True)
    sp.set_defaults(fn=cmd_report)

    sp = sub.add_parser("repin", help="move engagement to a new target commit")
    sp.add_argument("--engagement", required=True)
    sp.add_argument("--commit", default=None)
    sp.set_defaults(fn=cmd_repin)

    sp = sub.add_parser("import-legacy",
                        help="import legacy artifacts/ into a DRY_RUN sealed run for parser checks")
    sp.add_argument("--engagement", required=True)
    sp.add_argument("--stage", type=int, default=None, choices=range(1, 15))
    sp.set_defaults(fn=cmd_import_legacy)

    sp = sub.add_parser("fleet", help="all engagements + rollups (--json)")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_fleet)

    sp = sub.add_parser("corpus", help="write the engagement's AiWrangler config and corpus")
    sp.add_argument("--engagement", required=True)
    sp.set_defaults(fn=cmd_corpus)

    sp = sub.add_parser("acks", help="export the engagement's AiWrangler trail for the sign-off")
    sp.add_argument("--engagement", required=True)
    sp.set_defaults(fn=cmd_acks)

    sp = sub.add_parser("findings", help="triage inbox for an engagement")
    sp.add_argument("--engagement", required=True)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_findings)

    sp = sub.add_parser("register", help="every finding of an engagement, with its status")
    sp.add_argument("--engagement", required=True)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_register)

    sp = sub.add_parser("pending", help="stage-13 ratification queue")
    sp.add_argument("--engagement", required=True)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_pending)

    sp = sub.add_parser("ui", help="operator dashboard (localhost web app)")
    sp.add_argument("--port", type=int, default=8787)
    sp.add_argument("--bind", default="127.0.0.1")
    sp.set_defaults(fn=cmd_ui)

    sp = sub.add_parser("list", help="list engagements")
    sp.set_defaults(fn=cmd_list)

    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
