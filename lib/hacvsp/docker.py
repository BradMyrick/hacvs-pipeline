"""Docker orchestration + the doctor, which fails closed.

Every stage executes via `docker compose run --rm stage-NN` with the pipeline
mounted read-only; what else each container can write is decided per run in
run_stage. Doctor checks the host before a stage is allowed to run:
  * docker present and responsive
  * every *_DIGEST / *_SHA256 pin frozen (no UNPINNED) unless --allow-unpinned
  * built images exist locally and match their recorded digests
  * cast on the PATH at the pinned Foundry version: it is how a signature is
    made and how every gate verifies one (lib/hacvsp/sig.py)
  * which uid the tools image's containers write as. Where that is another uid
    than the CLI's, a stage's container can write only into a directory the
    umask leaves open to it, and the engagement's own directories keep the
    template's modes: doctor names both settings (docs/OPERATIONS.md, section 8)
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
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


# ---- the uid a container writes as ------------------------------------------
# A uid that is neither the owner of a directory nor of its group: the bits for others.
ANY = (-1, -1)
_identity: dict = {"asked": False, "who": None, "problem": None}


def _run_probe() -> tuple[tuple[int, int] | None, str | None]:
    """((uid, gid), None) that a container of the tools image writes as, as this host
    sees it; or (None, why Docker could not say). One container, no network, a
    read-only root: it writes a single file into a directory of this process, and
    the owner of that file is the answer.

    On a daemon owned by the CLI's user a container's root is that user, and nothing
    comes of it. On 2026-12-14 this sandbox's daemon ran its containers as another
    uid: what they wrote showed as owned by 65534, and a stage could write only into
    a world-writable directory."""
    image = spec.load_pins().get("TOOLS_IMAGE", "")
    if not image:
        return None, "docker/pins.env names no TOOLS_IMAGE"
    probe_dir = Path(tempfile.mkdtemp(prefix="hacvsp-uid-probe-"))
    try:
        # Which uid can write there is the question, so the directory is open to all.
        probe_dir.chmod(0o777)
        res = subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges", "--volume", f"{probe_dir}:/probe",
             "--entrypoint", "/bin/sh", image, "-c", ": > /probe/owner"],
            capture_output=True, text=True, timeout=300)
        if res.returncode != 0:
            said = (res.stderr.strip() or res.stdout.strip())[:200]
            return None, f"a container of {image} could not write a file on this host: {said}"
        made = probe_dir / "owner"
        if not made.is_file():
            return None, f"a container of {image} ran and wrote no file to read"
        return _owner(made), None
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"the probe container could not run: {exc}"
    finally:
        # The probe's own directory, made three lines above: nothing else is in it.
        shutil.rmtree(probe_dir, ignore_errors=True)


def _owner(path: Path) -> tuple[int, int]:
    found = path.stat()
    return found.st_uid, found.st_gid


def container_identity(refresh: bool = False) -> tuple[tuple[int, int] | None, str | None]:
    """(uid, gid) a container of the tools image writes as, and None; or None and the
    reason Docker could not say. Read once per process unless `refresh`."""
    if refresh or not _identity["asked"]:
        who, problem = _run_probe()
        _identity.update(asked=True, who=who, problem=problem)
    return _identity["who"], _identity["problem"]


def _umask() -> int:
    """The process's umask. Python has no way to read it without setting it."""
    mask = os.umask(0)
    os.umask(mask)
    return mask


def uid_problem(who: tuple[int, int]) -> str | None:
    """Why a stage's container could not write what the CLI makes on this host, or None
    when it can. The CLI makes each run's directory, its copy of the checkout and its
    scratch under the shell's umask. A container writing as another uid can write into
    those only where the umask leaves the bits open to it."""
    uid, gid = who
    if uid == os.geteuid():
        return None
    mask = _umask()
    # A directory the CLI makes carries its primary group. A container can use the
    # group bits only when its own primary gid is that group: its supplementary
    # groups are its own, not the CLI user's. On 2026-12-14 the CLI user belonged to
    # 65534 among other groups, and the containers wrote as 65534: the group bits of
    # a 0775 directory still kept them out.
    if not mask & 0o002 or (gid == os.getegid() and not mask & 0o020):
        return None
    return (f"the tools image's containers write as uid {uid} (gid {gid}) and the CLI runs as "
            f"uid {os.geteuid()} (gid {os.getegid()}), so a stage's container can write only "
            f"into a directory open to that uid. This shell's umask is {mask:04o}, which closes "
            f"the directory each run makes, its copy of the checkout and its scratch: the stage "
            f"would fail at its first write. Start the CLI from a shell with `umask 0`. The "
            f"engagement's own directories are copied from the template and keep their modes, "
            f"and Stage 14 writes there: once, after `hacvsp audit`, run `chmod a+rwX "
            f"engagements/<slug> engagements/<slug>/artifacts`. docs/OPERATIONS.md, section 8, "
            f"has both")


def host_hint() -> str | None:
    """What a host needs where the containers write as another uid than the CLI, or
    None. For the moment an engagement is made, which is when the one-time chmod
    can be run."""
    who, _ = container_identity(refresh=True)
    if who is None or who[0] == os.geteuid():
        return None
    mask = _umask()
    umask_line = (f"this shell's umask is {mask:04o}: start the CLI from a shell with `umask 0` "
                  f"before any stage" if mask & 0o002 else
                  "this shell's umask is 0000, which is what the stages need")
    return "\n".join([
        f"    this host: the tools image's containers write as uid {who[0]} (gid {who[1]}), and "
        f"the CLI runs as uid {os.geteuid()}",
        f"    {umask_line}",
        "    once, before Stage 14: chmod a+rwX engagements/<slug> engagements/<slug>/artifacts "
        "(the engagement is copied from the template with its modes)",
        "    docs/OPERATIONS.md, section 8, has both"])


def unreachable(who: tuple[int, int], need: list[tuple[Path, bool]]) -> list[tuple[Path, bool]]:
    """The entries of `need`, (path, whether a file must be written in it), that a
    process running as `who` cannot pass through or write in, by their modes. A
    directory that is not there is left to the run."""
    out = []
    for path, write in need:
        try:
            found = path.stat()
        except OSError:
            continue
        mode = stat.S_IMODE(found.st_mode)
        # Only the primary gid: a process's supplementary groups are its own.
        uid, gid = who
        if uid == found.st_uid:
            bits = (mode >> 6) & 7
        elif gid == found.st_gid:
            bits = (mode >> 3) & 7
        else:
            bits = mode & 7
        wanted = 0b011 if write else 0b001
        if (bits & wanted) != wanted:
            out.append((path, write))
    return out


def shown(path: Path) -> str:
    """A path as the user types it: relative to the repository when it is inside it."""
    try:
        return path.resolve().relative_to(spec.REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return str(path)


def why_blocked(path: Path, write: bool) -> str:
    """One blocked directory, as the stage names it before it stops."""
    mode = stat.S_IMODE(path.stat().st_mode)
    return (f"{shown(path)} is {mode:04o}, and the uid a stage's container writes as needs "
            f"{'write and search' if write else 'search'} there")


def stage_directories(eng_dir: Path, n: int, who: tuple[int, int] | None) -> list[tuple[Path, bool]]:
    """Why stage n's container cannot reach what it must write in this engagement, by
    the modes of the directories that exist before the run. Empty when it can.

    Every stage's container reaches its own run directory through artifacts/ and
    artifacts/runs/, which it must pass through. Stage 14 writes the engagement root
    and artifacts/. Stage 12's container runs as the Kontrol image's uid, another one
    again, so it is judged as any other uid. The run's own directory, its copy of the
    checkout and its scratch are made by the CLI under its umask, which doctor judges."""
    if who is None:
        return []
    need = [(eng_dir / "artifacts", False), (eng_dir / "artifacts" / "runs", False)]
    if n == 14:
        need += [(eng_dir, True), (eng_dir / "artifacts", True)]
    return unreachable(ANY if n == 12 else who, need)


def doctor(allow_unpinned: bool = False, allow_missing_images: bool = False) -> list[str]:
    """The host, checked before a stage runs. Returns every failure."""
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

    try:
        spec.compilers(pins)
    except ValueError as exc:
        failures.append(f"docker/pins.env does not name the compilers the tools image "
                        f"carries whole: {exc}")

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

    docker_down = failures == ["docker daemon not reachable"]
    images_refused = any(f.startswith("image ") for f in failures)
    if not allow_missing_images and not docker_down and not images_refused:
        # The images are there, so the probe can run: ask which uid they write as.
        who, problem = container_identity(refresh=True)
        if problem is not None:
            failures.append(f"cannot say which uid the tools image's containers write as, so "
                            f"the directories a run makes cannot be checked: {problem}")
        elif who is not None:
            said = uid_problem(who)
            if said:
                failures.append(said)

    return failures
