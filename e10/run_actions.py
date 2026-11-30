"""Trusted GitHub-hosted adapter for the E10 synthetic suite."""

import json
import os
import re
import runpy
import subprocess
import tempfile
from pathlib import Path


IMAGE = "docker.io/library/python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"


def docker(*args, data=None, timeout=25):
    # Do not pass runner credentials, output paths or workflow command files to Docker.
    env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"],
           "E10_HOST_ONLY_CANARY": "synthetic-not-a-secret"}
    return subprocess.run(["docker", "--context", "default", *args], input=data,
                          capture_output=True, env=env, timeout=timeout)


def main():
    if (os.environ.get("GITHUB_REPOSITORY") != "alexvinidiktov/ci-pilot"
            or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("FAIL E10: unexpected execution context")
    sha = os.environ["GITHUB_WORKFLOW_SHA"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or sha != os.environ["GITHUB_SHA"]:
        raise SystemExit("FAIL E10: unexpected recipe SHA")

    suite = runpy.run_path(str(Path(__file__).with_name("run_ci_pilot_e10.py")))
    suite["experiment"].__globals__["docker"] = docker
    endpoint = docker("context", "inspect", "default", "--format", "{{.Endpoints.docker.Host}}")
    if endpoint.returncode or endpoint.stdout.strip() != b"unix:///var/run/docker.sock":
        raise SystemExit("FAIL E10: Docker endpoint is not the local runner socket")
    result = docker("image", "inspect", IMAGE)
    if result.returncode:
        raise SystemExit("FAIL E10: pinned image unavailable")
    [image] = json.loads(result.stdout)
    if (not re.fullmatch(r"sha256:[0-9a-f]{64}", image["Id"])
            or image["Os"] != "linux" or image["Config"].get("Volumes")):
        raise SystemExit("FAIL E10: unexpected image")
    with tempfile.TemporaryDirectory(prefix="ci-pilot-e10-", dir=os.environ["RUNNER_TEMP"]) as evidence:
        suite["experiment"](image["Id"], Path(evidence))
    print("PASS E10 Actions", json.dumps({"recipe_sha": sha, "image": IMAGE,
          "run_id": int(os.environ["GITHUB_RUN_ID"]), "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
          "synthetic": True}, sort_keys=True))


if __name__ == "__main__":
    main()
