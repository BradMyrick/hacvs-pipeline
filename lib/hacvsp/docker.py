"""Docker orchestration + fail-closed doctor.

Every stage executes via `docker compose run --rm stage-NN` with the
engagement mounted read-write and the pipeline mounted read-only. Doctor
verifies the hermetic guarantee before anything is allowed to run:
  * docker present and responsive
  * every *_DIGEST / *_SHA256 pin frozen (no UNPINNED) unless --allow-unpinned
  * built images exist locally and match their recorded digests
  * cast on the PATH at the pinned Foundry version: it is how a signature is
    made and how every gate verifies one (lib/hacvsp/sig.py)
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from . import evidence, sig, spec

REPO_ROOT = spec.REPO_ROOT
PINS_ENV = REPO_ROOT / "docker" / "pins.env"
COMPOSE = REPO_ROOT / "docker" / "compose.yaml"


def _compose_base(eng_dir: Path) -> list[str]:
    return [
        "docker", "compose",
        # compose file lives in docker/; all its relative paths (build context,
        # volume mounts) are written repo-root-relative, so pin the project
        # directory explicitly or they resolve against docker/ (the doubled
        # `docker/docker` failure mode).
        "--project-directory", str(REPO_ROOT),
        "--env-file", str(PINS_ENV),
        "-f", str(COMPOSE),
    ]


def _writable_for_kontrol(*dirs: Path) -> None:
    """Kontrol runs as the image's uid 1010. Only the run's own directory and its work
    copy are made writable for that uid, and nothing else in the engagement."""
    import stat
    for top in dirs:
        for p in [top, *top.rglob("*")]:
            extra = stat.S_IROTH | stat.S_IWOTH
            if p.is_dir():
                extra |= stat.S_IXOTH
            try:
                p.chmod(p.stat().st_mode | extra)
            except OSError:
                pass


def project_dir(eng_dir: Path, run_id: str) -> Path:
    """What to mount as `/work` for `run_id`: inside the run's copy, the directory
    that was the engagement's target. Raises EvidenceError when the run records
    no copy, or the recorded directory is not there."""
    try:
        work = evidence.load_meta(eng_dir, run_id).get("work")
    except evidence.EvidenceError:
        work = None
    target_dir = evidence.work_target_dir(work)
    if target_dir is None:
        raise evidence.EvidenceError(
            f"run {run_id} records no work copy to run stage in (lib/hacvsp/workcopy.py)")
    project = eng_dir / evidence.WORK_REL / run_id / target_dir
    if not project.is_dir():
        raise evidence.EvidenceError(f"the work copy of run {run_id} has no directory {target_dir!r}")
    return project


def run_stage(eng_dir: Path, n: int, run_id: str, detach: bool = False) -> tuple[int, str | None]:
    """Run stage n inside its pinned container for `run_id`.

    Returns (exit_code, container_id). Detached runs omit `--rm` so Docker retains
    the container's exit status for `evidence.refresh()` and store container_id in
    RUN.json immediately on launch.

    What the container can write is decided here and nowhere in the runner. The
    engagement is mounted read-only with the run's own directory mounted read-write
    inside it. Stages 1 to 12 also get the run's disposable copy of the checkout
    as `/work`, read-write, and the checkout itself as `/target`, read-only
    (lib/hacvsp/workcopy.py). `/work` is the directory the copy holds where
    `/target` sat: the copy's root, or the one an engagement made with `--subdir`
    names. A stage that runs tools is not launched without a recorded copy. Such a
    stage also gets `work/scratch/<run_id>/` as `/scratch`, read-write, for what it
    keeps and no tool may see: the tools compile the copy, and nothing else.
    Stage 14 assembles the bundle at the engagement root, so it gets the
    engagement read-write, with the client's clone read-only inside."""
    eng_dir = eng_dir.resolve()
    env = dict(os.environ)
    env["ENGAGEMENT_DIR"] = str(eng_dir)
    env["HACVSP_RUN_ID"] = run_id
    env["HACVSP_RUN_DIR"] = f"/engagement/artifacts/runs/{run_id}"
    if n == 12:
        env.setdefault("KPROFILE_TELEMETRY_DISABLED", "true")

    run_dir = eng_dir / evidence.ARTIFACTS_REL / "runs" / run_id
    work = eng_dir / evidence.WORK_REL / run_id
    checkout = (eng_dir / "target").resolve()
    if n == 14:
        # Stage 14 assembles the bundle at the engagement root, so it writes the
        # engagement. The client's clone inside it stays read-only.
        clone = eng_dir / "repo" if (eng_dir / "repo").is_dir() else checkout
        volumes = [f"{eng_dir}:/engagement", f"{clone}:/engagement/{clone.relative_to(eng_dir)}:ro"]
    else:
        # Everything of the engagement is read-only except the run's own directory.
        volumes = [f"{eng_dir}:/engagement:ro", f"{run_dir}:/engagement/artifacts/runs/{run_id}"]
    if n in evidence.WORK_STAGES:
        # The disposable copy of the checkout, read-write, and the checkout itself,
        # read-only (lib/hacvsp/workcopy.py). /work is the directory target/ named.
        project = project_dir(eng_dir, run_id)
        env["HACVSP_WORK_DIR"] = "/work"
        env["HACVSP_SCRATCH_DIR"] = "/scratch"
        scratch = eng_dir / evidence.SCRATCH_REL / run_id
        scratch.mkdir(parents=True, exist_ok=True)
        volumes += [f"{project}:/work", f"{checkout}:/target:ro", f"{scratch}:/scratch"]
    if n == 12:
        _writable_for_kontrol(run_dir, work)

    cmd = _compose_base(eng_dir)
    cmd += ["run"]
    cmd += ["-d"] if detach else ["--rm"]
    for volume in volumes:
        cmd += ["--volume", volume]
    cmd += [f"stage-{n:02d}"]

    log_dir = eng_dir / "logs"
    log_dir.mkdir(exist_ok=True)
    log_path = log_dir / f"stage-{n:02d}.log"

    print(f"==> docker compose run stage-{n:02d} (engagement: {eng_dir.name}, run: {run_id})")
    print(f"    log: {log_path}")
    if detach:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
        with open(log_path, "ab") as logf:
            logf.write((proc.stdout + proc.stderr).encode())
        cid = None
        if proc.returncode == 0:
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            cid = lines[-1] if lines else None
            if cid:
                evidence.record_container(eng_dir, run_id, cid)
            print(f"    (detached container {cid or '?'}; inspect with: "
                  f"hacvsp gate {n} --engagement {eng_dir.name} --run {run_id})")
        else:
            print(f"!! stage-{n:02d} detached launch FAILED (exit {proc.returncode}): "
                  f"see {log_path}", file=sys.stderr)
        return proc.returncode, cid

    with open(log_path, "ab") as logf:
        proc = subprocess.run(cmd, env=env, stdout=logf, stderr=subprocess.STDOUT)
    if proc.returncode != 0:
        print(f"!! stage-{n:02d} runner FAILED (exit {proc.returncode}): "
              f"see {log_path}", file=sys.stderr)
    return proc.returncode, None


def follow_logs(eng_dir: Path, n: int) -> int:
    eng_dir = eng_dir.resolve()
    env = dict(os.environ)
    env["ENGAGEMENT_DIR"] = str(eng_dir)
    log_path = eng_dir / "logs" / f"stage-{n:02d}.log"
    if not log_path.exists():
        print(f"no log yet: {log_path}", file=sys.stderr)
        return 1
    cmd = ["tail", "-n", "200", "-F", str(log_path)]
    return subprocess.run(cmd).returncode


def doctor(allow_unpinned: bool = False, allow_missing_images: bool = False) -> list[str]:
    """Fail-closed environment verification. Returns failure list."""
    failures: list[str] = []

    try:
        subprocess.run(["docker", "info"], capture_output=True, check=True)
    except Exception:
        failures.append("docker daemon not reachable")

    found, problem = sig.cast_status()
    pinned = sig.pinned_cast()
    if found is None:
        failures.append(f"{problem}. Signing and every signature check need cast {pinned}")
    elif found != pinned:
        failures.append(f"cast version {found} is not the pinned {pinned}: a signature is "
                        f"verified by one cast version only")

    pins = spec.load_pins()
    unpinned = {k: v for k, v in pins.items() if v == "UNPINNED"}
    if unpinned and not allow_unpinned:
        failures.append(
            f"unfrozen pins in docker/pins.env: {', '.join(sorted(unpinned))} "
            "(run: make pin)"
        )
    elif unpinned:
        print(f"!! WARN bootstrap mode, unfrozen pins: {', '.join(sorted(unpinned))}")

    for img_var, dig_var in (
        ("TOOLS_IMAGE", "TOOLS_IMAGE_DIGEST"),
        ("KONTROL_IMAGE", "KONTROL_IMAGE_DIGEST"),
    ):
        image = pins.get(img_var, "")
        want = pins.get(dig_var, "UNPINNED")
        if want == "UNPINNED":
            continue
        if allow_missing_images:
            continue
        res = subprocess.run(
            ["docker", "image", "inspect", image, "--format", "{{.Id}}"],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            failures.append(f"image {image} not built/pulled (run: make build)")
        elif res.stdout.strip() != want:
            failures.append(
                f"image {image} digest {res.stdout.strip()} != pinned {want} "
                "(rebuild or re-pin)"
            )

    return failures
