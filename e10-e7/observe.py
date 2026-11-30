"""Trusted hosted observer. Fetch a commit by SHA and never check it out."""

import os
import re
import subprocess
import tempfile


REMOTE = "https://github.com/alexvinidiktov/ci-pilot.git"
IMAGE = "docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"


def check(ok):
    if not ok:
        raise ValueError


def observe():
    m = os.environ["PILOT_CANDIDATE"]
    transaction = os.environ["PILOT_TRANSACTION"]
    check(re.fullmatch(r"[0-9a-f]{40}", m) and re.fullmatch(r"[0-9a-f]{32}", transaction))
    check(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as work:
        env = {"PATH": "/usr/bin:/bin", "HOME": work, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}

        def call(args, data=None, timeout=30):
            result = subprocess.run(args, cwd=work, env=env, input=data, capture_output=True, timeout=timeout)
            check(result.returncode == 0)
            return result.stdout

        def git(*args):
            return call(["git", "-c", "http.followRedirects=false", *args])

        git("init", "--quiet", "--template=")
        git("fetch", "--quiet", "--depth=1", "--no-tags", REMOTE, m)
        check(git("rev-parse", "FETCH_HEAD").strip() == m.encode())
        entry = git("ls-tree", m)
        check(re.fullmatch(rb"100644 blob [0-9a-f]{40}\tfixture\.py\n", entry))
        check(int(git("cat-file", "-s", f"{m}:fixture.py")) <= 80)
        fixture = git("show", f"{m}:fixture.py")
        # This public pilot accepts only its harmless arithmetic fixture, not general PR code.
        check(re.fullmatch(rb'print\(f"E10-E7: \{[1-9] \* [1-9] - [1-9]\}"\)\n', fixture))

        docker = ["docker", "--host", "unix:///var/run/docker.sock"]
        call(docker + ["pull", IMAGE], timeout=90)
        check(call(docker + ["image", "inspect", "--format", "{{json .Config.Volumes}}", IMAGE]).strip()
              in (b"null", b"{}"))
        result = call(docker + ["run", "--rm", "-i", "--pull=never", "--network=none", "--read-only",
                                "--user=65534:65534", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                                "--pids-limit=32", "--memory=128m", "--cpus=1", "--log-driver=none",
                                IMAGE, "python", "-I", "-B", "-"], data=fixture)
        # Trusted assertion; neither stdout nor exit 0 on its own is an attestation.
        check(result == b"E10-E7: 47\n")
    print(f"PASS E10-E7 observer: transaction={transaction} candidate={m}")


if __name__ == "__main__":
    try:
        observe()
    except Exception:
        raise SystemExit("FAIL E10-E7 observer: context, exact snapshot, sandbox or expected result") from None
