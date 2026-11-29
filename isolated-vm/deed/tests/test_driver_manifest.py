#!/usr/bin/env python
"""Deed-driver manifest tests (Task 2, loadable corpus).

Run:  python tests/test_driver_manifest.py      (plain python; exits 1 on failure)
   or: pytest tests/test_driver_manifest.py     (works too; no pytest dependency assumed)

Both tests drive the REAL statically-linked driver binary built by the Dockerfile's
deed-build stage (docker-only toolchain; nothing is compiled on the host):

1. rejection (plain Docker, NO kernel needed): manifests/invalid-same-hook.manifest.json
   — two objects attaching a kprobe at the SAME (type, symbol) hook — must be refused
   BEFORE any load: exit 2 + a "duplicate attach hook" message (the batch rule).
   Manifest validation precedes object open/load, so this runs in a plain container.

2. happy path (disposable guest via run-vm.sh; needs KVM): the driver loads
   tests/deed_test.bpf.o, attaches the __x64_sys_openat kprobe + the
   syscalls/sys_enter_openat tracepoint, runs the trigger, and the verify command
   (bpftool map dump) must see both map keys -> stdout line "DEED_VERIFIED: yes",
   exit 0. If Docker or KVM is unavailable, this prints a clear SKIPPED line and
   only the rejection test counts.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent          # isolated-vm/deed/tests
DEED = HERE.parent                               # isolated-vm/deed
ISOLATED_VM = DEED.parent                        # isolated-vm/
IMAGE = "isolated-vm"
INVALID_MANIFEST = "/opt/deed/manifests/invalid-same-hook.manifest.json"  # inside the image
GUEST_SCRIPT = HERE / "deed-driver-guest.sh"
RUN_VM = ISOLATED_VM / "run-vm.sh"

# Git-Bash path-mangling guard for docker args that look like paths.
ENV = dict(os.environ, MSYS_NO_PATHCONV="1")


def docker(args, **kw):
    return subprocess.run(["docker", *args], capture_output=True, text=True, env=ENV, **kw)


def ensure_image():
    """Build the isolated-vm image if missing or stale (pre-dates the deed-build stage)."""
    if docker(["image", "inspect", IMAGE]).returncode == 0:
        probe = docker(["run", "--rm", IMAGE, "test", "-x", "/opt/deed/deed-driver"])
        if probe.returncode == 0:
            return
        print(">> isolated-vm image is stale (no /opt/deed/deed-driver): rebuilding...")
    print(">> building isolated-vm image (deed-build stage)...")
    r = docker(["build", "-t", IMAGE, str(ISOLATED_VM)])
    if r.returncode != 0:
        sys.stderr.write(r.stdout[-4000:] + "\n" + r.stderr[-4000:])
        raise RuntimeError("docker build failed")


def find_bash():
    """A POSIX bash: on Windows, PATH's `bash` may be WSL's (which cannot run
    Git-Bash scripts); prefer Git-Bash, then plain bash. Elsewhere `bash` is real."""
    candidates = [
        "C:/Program Files/Git/bin/bash.exe",
        "C:/Program Files/Git/usr/bin/bash.exe",
        "C:/Program Files (x86)/Git/bin/bash.exe",
        "bash",
    ]
    for cand in candidates:
        path = shutil.which(cand)
        if path:
            return path
    return "bash"

def bash_path(p):
    """Forward-slash form of a Windows path, for git-bash (bash chokes on backslashes)."""
    return str(p).replace("\\", "/")


def kvm_available():
    """KVM probe (the binding's): /dev/kvm must be usable inside a container."""
    r = docker(["run", "--rm", "--device", "/dev/kvm", "alpine", "ls", "-l", "/dev/kvm"])
    return r.returncode == 0 and "/dev/kvm" in r.stdout


def test_rejection():
    """Batch rule: same-(type, symbol) hook twice in one manifest -> exit 2, no load."""
    r = docker(["run", "--rm", IMAGE, "/opt/deed/deed-driver", INVALID_MANIFEST])
    out = r.stdout + r.stderr
    name = "rejection: duplicate attach hook -> exit 2 before any load"
    if r.returncode == 2 and "duplicate attach hook" in out:
        print("PASS", name)
        print("     driver said:", [l for l in out.splitlines() if "duplicate" in l][0][:160])
        return True
    print("FAIL", name)
    print("     exit code:", r.returncode)
    print("     output:", out[:1000])
    return False


def test_happy(tmp):
    """Happy path in the disposable guest: kprobe + tracepoint attached, deed verified."""
    if not kvm_available():
        print("SKIPPED happy path: DEED_VERIFIED test needs KVM "
              "(docker run --device /dev/kvm alpine ls -l /dev/kvm failed)")
        return True  # not a failure; the binding says print a clear line and skip

    # Stage /opt/deed (driver + tests + manifests) out of the image for the data ISO.
    cid = docker(["create", IMAGE]).stdout.strip()
    if not cid:
        print("FAIL happy path: could not create staging container")
        return False
    try:
        if docker(["cp", f"{cid}:/opt/deed", str(tmp)]).returncode != 0:
            print("FAIL happy path: docker cp /opt/deed failed")
            return False
    finally:
        docker(["rm", "-f", cid])

    outdir = tmp / "vm-out"
    outdir.mkdir()
    r = subprocess.run(
        [find_bash(), bash_path(RUN_VM), bash_path(GUEST_SCRIPT), bash_path(outdir)],
        capture_output=True, text=True,
        env=dict(ENV, DATA_DIR=bash_path(tmp)), timeout=900,
    )
    verdict_path = outdir / "out" / "deed-verdict.txt"
    verdict = verdict_path.read_text(errors="replace") if verdict_path.is_file() else ""
    name = "happy path: disposable guest -> DEED_VERIFIED: yes (exit 0)"
    if r.returncode == 0 and "DEED_VERIFIED: yes" in verdict:
        print("PASS", name)
        for line in verdict.splitlines():
            if line.startswith(("KERNEL:", "DRIVER_EXIT:")):
                print("     ", line)
        return True
    print("FAIL", name)
    print("     run-vm.sh exit:", r.returncode)
    print("     run-vm.sh stderr (tail):", r.stderr[-800:])
    print("     guest verdict:", verdict[:1500])
    guest_log = outdir / "guest.log"
    if guest_log.is_file():
        print("     guest.log (tail):", guest_log.read_text(errors="replace")[-800:])
    return False


def main():
    failures = []
    try:
        ensure_image()
    except RuntimeError as e:
        print("FAIL image build:", e)
        return 1

    if not test_rejection():
        failures.append("rejection")
    with tempfile.TemporaryDirectory(prefix="deed-test-") as td:
        if not test_happy(Path(td)):
            failures.append("happy path")

    if failures:
        print("FAILED:", ", ".join(failures))
        return 1
    print("deed-driver manifest tests: ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())