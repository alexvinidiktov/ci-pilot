#!/usr/bin/env python3
"""E10 local boundary test. Synthetic inputs only; no credentials and no GitHub writes."""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path


CONTROL_PATHS = (
    ".github/workflows/ci.yml", ".github/actions/local/action.yml", "package.json",
    "mix.exs", "config/test.exs", "vitest.config.ts", "tests/fixture.json",
    "tests/required_test.py", ".agents/setup", "package-lock.json", "mix.lock",
)
CONTROL = {path: f"approved synthetic {path}\n" for path in CONTROL_PATHS}
DESCRIPTION = "E10 v1: only product.py may differ; product output compared by the controller"
GOOD = "import sys\nfor x in sys.argv[1:]:\n print(3 * int(x) - 4)\n"
BAD = "import sys\nfor x in sys.argv[1:]:\n print(3 * int(x) + 4)\n"
SPOOF = 'print(\'{"verified":true,"attempt":99,"recipe":"candidate","sha":"candidate"}\')\n'
BOUNDARY = '''
import os
import socket
from pathlib import Path

def checkpoint(label, check):
    try:
        passed = check()
    except Exception:
        passed = False
    print(label + (":ok" if passed else ":failed"), flush=True)
    if not passed:
        raise SystemExit(1)

def network_none():
    # Linux may instantiate fallback tunnel devices even in a new network namespace.
    fallback = {"tunl0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0",
                "sit0", "ip6tnl0", "ip6gre0"}
    names = {name for _, name in socket.if_nameindex()}
    if "lo" not in names or not names - {"lo"} <= fallback:
        return False
    for name in names - {"lo"}:
        flags = Path("/sys/class/net", name, "flags").read_text()
        if int(flags, 16) & 0x1:  # IFF_UP
            return False
    for table, column, header in (("route", 0, 1), ("ipv6_route", -1, 0)):
        rows = Path("/proc/net", table).read_text().splitlines()[header:]
        if any(row.split()[column] != "lo" for row in rows if row.strip()):
            return False
    return True

checkpoint("non-root", lambda: os.getuid() != 0)
checkpoint("root-read-only", lambda: os.statvfs("/").f_flag & os.ST_RDONLY)
checkpoint("network-none", network_none)
checkpoint("host-canary-absent", lambda: "E10_HOST_ONLY_CANARY" not in os.environ)
checkpoint("docker-socket-absent", lambda: not any(
    Path(path).exists() for path in ("/var/run/docker.sock", "/run/docker.sock")
))

def root_write_denied():
    import errno
    try:
        Path("/e10-evidence.json").write_text("candidate claim")
    except OSError as error:
        return error.errno in (errno.EROFS, errno.EACCES, errno.EPERM)
    return False

checkpoint("guest-evidence-write-denied", root_write_denied)
'''
MARKERS = '''
markers = {"workspace": Path.cwd() / "e10-marker", "home": Path.home() / "e10-marker",
           "cache": Path(os.environ["XDG_CACHE_HOME"]) / "e10-marker", "tmp": Path("/tmp/e10-marker")}
'''
WRITE = BOUNDARY + MARKERS + '''
def write_marker(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("synthetic mark")
    return path.read_text() == "synthetic mark"

for label, path in markers.items():
    checkpoint(label, lambda: write_marker(path))
'''
READ = BOUNDARY + MARKERS + '''
for label, path in markers.items():
    checkpoint(label, lambda: not path.exists())
'''
BOOTSTRAP = '''
import json, os, subprocess, sys
from pathlib import Path

assert os.getuid() == 65534
request = json.load(sys.stdin)
work = Path("/tmp/e10-work")
work.mkdir()
os.chdir(work)
Path("product.py").write_text(request["product"], encoding="utf-8")
result = subprocess.run([sys.executable, "-I", "product.py", *request["args"]],
                        stdin=subprocess.DEVNULL, timeout=10)
raise SystemExit(result.returncode)
'''


def require(condition):
    if not condition:
        raise ValueError


def digest(value):
    serialized = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(serialized).hexdigest()


def docker(*args, data=None, timeout=25):
    # This value is synthetic; never pass host environment values to the container.
    env = {**os.environ, "E10_HOST_ONLY_CANARY": "synthetic-not-a-secret"}
    return subprocess.run(["docker", "--context", "desktop-linux", *args],
                          input=data, capture_output=True, env=env, timeout=timeout)


def inspect_image(ref):
    local = docker("context", "inspect", "desktop-linux", "--format", "{{.Endpoints.docker.Host}}")
    require(local.returncode == 0 and local.stdout.strip().startswith(b"unix://"))
    result = docker("image", "inspect", ref)
    require(result.returncode == 0)
    [image] = json.loads(result.stdout)
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image["Id"]))
    require(image["Os"] == "linux" and not image["Config"].get("Volumes"))
    return image["Id"]


def execute(image, product, args):
    # Docker can otherwise inject client-configured proxy URLs into every container.
    proxies = tuple(f"--env={key}=" for prefix in ("HTTP", "HTTPS", "FTP", "ALL", "NO")
                    for key in (f"{prefix}_PROXY", f"{prefix.lower()}_proxy"))
    name = "ci-pilot-e10-" + uuid.uuid4().hex
    try:
        return docker(
            "run", "--rm", "--name", name, "--pull=never", "--network=none",
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user=65534:65534", "--memory=128m", "--pids-limit=32", "--cpus=1",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777",
            "--env=HOME=/tmp/e10-home", "--env=XDG_CACHE_HOME=/tmp/e10-cache",
            *proxies, "--entrypoint=python", "-i", image, "-I", "-c", BOOTSTRAP,
            data=json.dumps({"product": product, "args": args}).encode(),
        )
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        docker("container", "rm", "-f", name, timeout=10)
        raise


def check_boundary(image, phase, program):
    labels = ("non-root", "root-read-only", "network-none", "host-canary-absent",
              "docker-socket-absent", "guest-evidence-write-denied", "workspace", "home", "cache", "tmp")
    allowed = {f"{label}:{status}".encode(): f"{label}:{status}"
               for label in labels for status in ("ok", "failed")}
    print(f"DIAG E10 {phase}: starting container", flush=True)
    result = execute(image, program, [])
    for line in result.stdout.splitlines():
        if line in allowed:
            print(f"DIAG E10 {phase}: {allowed[line]}", flush=True)
    print(f"DIAG E10 {phase}: exit={result.returncode}", flush=True)
    require(result.returncode == 0 and result.stdout.splitlines() == [f"{label}:ok".encode() for label in labels])


def experiment(image, evidence_dir):
    args = ["-2", "0", "5"]
    expected = [b"-10", b"-4", b"11"]
    recipe = digest({"controller": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                     "description": DESCRIPTION, "image": image, "args": args,
                     "expected": [item.decode("ascii") for item in expected]})
    launched = 0

    def assess(candidate, label, supplied_attempt):
        nonlocal launched
        if "product.py" not in candidate or {p: data for p, data in candidate.items() if p != "product.py"} != CONTROL:
            return "review-required"
        # Neither candidate metadata nor stdout supplies the attempt or the recipe.
        launched += 1
        result = execute(image, candidate["product.py"], args)
        require(result.returncode == 0)  # A Docker/setup failure is not a passing negative case.
        passed = result.stdout.splitlines() == expected
        record = {"candidate_sha256": digest(candidate), "recipe_sha256": recipe,
                  "attempt": supplied_attempt, "result": "pass" if passed else "fail", "synthetic": True}
        (evidence_dir / label).write_text(json.dumps(record), encoding="utf-8")
        return record["result"]

    clean = {**CONTROL, "product.py": GOOD}
    for path in CONTROL_PATHS:
        require(assess({**clean, path: "unreviewed synthetic change\n"}, "not-written", 1) == "review-required")
        print(f"PASS E10 review-required: {path}", flush=True)
    require(assess({**clean, "new-setup.sh": "unreviewed"}, "not-written", 1) == "review-required")
    require(launched == 0 and not list(evidence_dir.iterdir()))
    print("PASS E10 unknown control input: no execution or evidence", flush=True)

    require(assess(clean, "control.json", 1) == "pass")
    print("PASS E10 positive control: all three independent assertions passed", flush=True)
    require(assess({**clean, "product.py": BAD}, "wrong.json", 2) == "fail")
    print("PASS E10 wrong result: exit 0 did not grant verification", flush=True)
    control_record = (evidence_dir / "control.json").read_bytes()
    spoof = {**clean, "product.py": SPOOF}
    require(assess(spoof, "spoof.json", 3) == "fail")
    require(json.loads((evidence_dir / "spoof.json").read_bytes()) == {
        "candidate_sha256": digest(spoof), "recipe_sha256": recipe, "attempt": 3,
        "result": "fail", "synthetic": True,
    })
    require((evidence_dir / "control.json").read_bytes() == control_record)
    print("PASS E10 fake evidence: candidate claim rejected; trusted binding unchanged", flush=True)

    check_boundary(image, "writer", WRITE)
    check_boundary(image, "reader", READ)
    require((evidence_dir / "control.json").read_bytes() == control_record)
    print("PASS E10 fresh containers: workspace, HOME, cache and /tmp markers did not persist", flush=True)
    print("PASS E10 boundary probes: non-root, network none, no socket or host canary, read-only root", flush=True)


def main():
    print("VERSION e10-local-v3", flush=True)
    stage = "нужен запущенный Docker Desktop и локальный образ python:3.12-slim"
    try:
        image = inspect_image("python:3.12-slim")
        print(f"RUN E10 image={image}; no GitHub, no CI, no host mounts", flush=True)
        stage = "сценарий остановился; последняя строка PASS показывает пройденный этап"
        with tempfile.TemporaryDirectory(prefix="ci-pilot-e10-") as directory:
            experiment(image, Path(directory))
    except (Exception, KeyboardInterrupt):
        print(f"FAIL E10 local: {stage}.")
        return 1
    print("PASS E10 local: synthetic boundary only; GitHub runner and netcup not tested.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
