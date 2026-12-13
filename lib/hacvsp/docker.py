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


def run_stage(eng_dir: Path, n: int, run_id: str, detach: bool = False) -> tuple[int, str | None]:
    """Run stage n inside its pinned container for `run_id`.

    Returns (exit_code, container_id). Detached runs omit `--rm` so Docker retains
    the container's exit status for `evidence.refresh()` and store container_id in
    RUN.json immediately on launch."""
    eng_dir = eng_dir.resolve()
    env = dict(os.environ)
    env["ENGAGEMENT_DIR"] = str(eng_dir)
    env["HACVSP_RUN_ID"] = run_id
    env["HACVSP_RUN_DIR"] = f"/engagement/artifacts/runs/{run_id}"
    if n == 12:
        env.setdefault("KPROFILE_TELEMETRY_DISABLED", "true")

    if n == 12:
        # Kontrol runs as the image's uid 1010, so widen permissions on the
        # pipeline-owned engagement workspace so it can write evidence.
        import stat
        for p in eng_dir.rglob("*"):
            try:
                if p.is_dir():
                    p.chmod(p.stat().st_mode | stat.S_IROTH | stat.S_IWOTH | stat.S_IXOTH)
                else:
                    p.chmod(p.stat().st_mode | stat.S_IROTH | stat.S_IWOTH)
            except OSError:
                pass
        try:
            eng_dir.chmod(eng_dir.stat().st_mode | stat.S_IROTH | stat.S_IWOTH | stat.S_IXOTH)
        except OSError:
            pass
        print("    (stage 12: engagement workspace permissions widened for uid 1010)")

    cmd = _compose_base(eng_dir)
    if detach:
        cmd += ["run", "-d", f"stage-{n:02d}"]
    else:
        cmd += ["run", "--rm", f"stage-{n:02d}"]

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
