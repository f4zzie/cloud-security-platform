"""Runs an installed Prowler and imports its result.

Prowler is a separate program with its own AWS calls, which the read-only guard of this product
does not see. It is started only on request, and only if the administrator installed it.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404 - fixed program, argument list, no shell
import tempfile
from pathlib import Path

from collectors.aws.session import AwsTarget
from collectors.base import CollectorError
from collectors.documents import MAX_BYTES
from collectors.importers import ExternalFinding, parse_prowler

TIMEOUT = 3600
_PROFILE = re.compile(r"[A-Za-z0-9_.@+-]{1,128}")
_ROLE = re.compile(r"arn:aws:iam::\d{12}:role/[\w+=,.@/-]{1,512}")
_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-\d")
_EXTERNAL_ID = re.compile(r"[\w+=,.@:/-]{2,1224}")


def available() -> str | None:
    return shutil.which("prowler")


def command(program: str, target: AwsTarget, output: Path) -> list[str]:
    options = [
        ("--profile", target.profile, _PROFILE),
        ("--role", target.role_arn, _ROLE),
        ("--external-id", target.external_id, _EXTERNAL_ID),
    ]
    arguments = [program, "aws", "--output-formats", "json-ocsf", "--no-banner", "--ignore-exit-code-3"]
    arguments += [f"--output-directory={output}", "--output-filename=result"]
    for name, value, pattern in options:
        if value:
            if not pattern.fullmatch(value):
                raise CollectorError(f"the value for {name} is not valid")
            arguments.append(f"{name}={value}")
    if target.regions:
        if not all(_REGION.fullmatch(r) for r in target.regions):
            raise CollectorError("a region name is not valid")
        arguments += ["--region", *target.regions]
    return arguments


def run(target: AwsTarget, timeout: int = TIMEOUT) -> list[ExternalFinding]:
    program = available()
    if program is None:
        raise CollectorError("Prowler is not installed on this host")
    with tempfile.TemporaryDirectory(prefix="cspm-prowler-") as folder:
        output = Path(folder)
        # Prowler needs the AWS settings of the environment, but not this application's secrets.
        environment = {k: v for k, v in os.environ.items() if not k.upper().startswith("CSPM_")}
        try:
            done = subprocess.run(  # noqa: S603  # nosec B603
                command(program, target, output),
                capture_output=True,
                timeout=timeout,
                check=False,
                env=environment,
            )
        except subprocess.TimeoutExpired as error:
            raise CollectorError(f"Prowler did not finish within {timeout} seconds") from error
        result = output / "result.ocsf.json"
        if done.returncode != 0 or not result.is_file():
            raise CollectorError(f"Prowler ended with exit code {done.returncode} and no usable result")
        if result.stat().st_size > MAX_BYTES:
            raise CollectorError("the Prowler result is too large to import")
        return parse_prowler(result.read_bytes())
