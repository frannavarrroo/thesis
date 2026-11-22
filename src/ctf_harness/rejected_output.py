"""Local diagnostics for rejected model responses."""

import hashlib
import json
import os
from pathlib import Path
from uuid import uuid4

from ctf_harness.contracts.base import Counter, Identifier, Record, Sha256
from ctf_harness.contracts.run import RunState


class RejectedOutputArtifact(Record):
    relative_path: Identifier
    sha256: Sha256
    byte_count: Counter
    stage: Identifier
    invocation_id: Identifier


def check_json(output: str) -> None:
    def object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JSON key")
        return result

    def invalid_constant(_: str) -> None:
        raise ValueError("nonfinite JSON constant")

    try:
        json.loads(output, object_pairs_hook=object_pairs, parse_constant=invalid_constant)
    except RecursionError:
        raise ValueError("JSON nesting limit exceeded") from None


def save_rejected_output(
    state: RunState, stage: str, invocation_id: str, output: str
) -> RejectedOutputArtifact:
    deployment = Path(state.config.file_identities[0].path)
    root = deployment.parent / state.config.deployment.artifact_directory
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = f"rejected-{uuid4().hex}.json"
    destination = root / name
    content = output.encode("utf-8", errors="surrogatepass")
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
    except OSError:
        destination.unlink(missing_ok=True)
        raise
    return RejectedOutputArtifact(
        relative_path=name,
        sha256=hashlib.sha256(content).hexdigest(),
        byte_count=len(content),
        stage=stage,
        invocation_id=invocation_id,
    )
