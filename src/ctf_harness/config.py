"""Local configuration inspection. This module never probes lab infrastructure."""

import hashlib
import os
import tomllib
from pathlib import Path
from typing import Literal, Self

from pydantic import JsonValue, model_validator

from ctf_harness.contracts.base import (
    Identifier,
    PositiveInt,
    PositiveSeconds,
    Record,
    Sha256,
)
from ctf_harness.contracts.labs import ComponentCatalogue, ComponentEntry, LabManifest


class Limits(Record):
    model_call_seconds: PositiveSeconds
    tool_call_seconds: PositiveSeconds
    run_seconds: PositiveSeconds
    regex_seconds: PositiveSeconds
    model_input_tokens: PositiveInt
    model_output_tokens: PositiveInt
    stored_response_bytes: PositiveInt
    browser_actions_per_call: PositiveInt
    target_requests_per_run: PositiveInt
    cancellation_grace_seconds: PositiveSeconds


class ModelConfiguration(Record):
    provider: Identifier | None = None
    model_id: Identifier | None = None
    mutable_alias: bool = False
    tokenizer: Literal["utf8-byte-ceiling-v1"]
    truncation_algorithm: Literal["drop-oldest-items-v1"]
    parameters: dict[str, JsonValue]
    credential_reference: Identifier | None = None

    @model_validator(mode="after")
    def opaque_credentials_only(self) -> Self:
        forbidden = {"api_key", "token", "password", "secret", "authorization"}

        def inspect(value: JsonValue) -> None:
            if isinstance(value, dict):
                for key, child in value.items():
                    if key.lower() in forbidden:
                        raise ValueError(
                            "credentials must use credential_reference, not parameters"
                        )
                    inspect(child)
            elif isinstance(value, list):
                for child in value:
                    inspect(child)

        inspect(self.parameters)
        return self


class CaptureConfiguration(Record):
    textual_media_types: tuple[Identifier, ...]
    decoding: Literal["declared-charset-else-utf8-replace"]
    truncation: Literal["prefix-bytes"]


class VersionConfiguration(Record):
    prompt_revision: Identifier
    tool_schema_revision: Identifier
    browser: Literal["chromium"]
    browser_revision_source: Literal["locked-playwright"]


class DeploymentConfiguration(Record):
    schema_version: Literal["2"]
    lab_manifests: tuple[Identifier, ...]
    component_catalogue: Identifier
    artifact_directory: Identifier
    limits: Limits
    model: ModelConfiguration
    capture: CaptureConfiguration
    versions: VersionConfiguration


class FileIdentity(Record):
    path: str
    sha256: Sha256


class InspectionResult(Record):
    schema_version: Literal["1"] = "1"
    configuration: DeploymentConfiguration
    files: tuple[FileIdentity, ...]
    labs: tuple[LabManifest, ...]
    catalogue: ComponentCatalogue
    live_execution_available: Literal[False] = False
    notices: tuple[str, ...]

    @property
    def catalogue_sha256(self) -> str:
        # Inspection appends the catalogue identity after the deployment and manifests.
        return self.files[-1].sha256

    def lookup_component(self, component_id: str) -> ComponentEntry | None:
        """Resolve an ID against the inspected local catalogue snapshot only."""
        return next(
            (entry for entry in self.catalogue.entries if entry.component_id == component_id),
            None,
        )


def configuration_path() -> Path:
    """Choose deployment configuration without searching unrelated directories."""
    return Path(os.environ.get("CTF_HARNESS_CONFIG", "config/deployment.toml"))


def inspect_configuration(path: Path) -> InspectionResult:
    """Validate schemas/references and hash exactly the bytes that were parsed.

    Relative references are resolved against the deployment file's parent directory.
    No output directory is created and no procedure is executed.
    """
    identities: list[FileIdentity] = []
    visited: set[Path] = set()

    def read(file: Path) -> bytes:
        resolved = file.resolve(strict=True)
        if resolved in visited:
            raise ValueError(f"duplicate referenced file: {resolved}")
        visited.add(resolved)
        data = resolved.read_bytes()
        identities.append(FileIdentity(path=str(resolved), sha256=hashlib.sha256(data).hexdigest()))
        return data

    config = DeploymentConfiguration.model_validate(tomllib.loads(read(path).decode("utf-8")))
    base = path.resolve().parent
    labs = tuple(
        LabManifest.model_validate_json(read(base / reference))
        for reference in config.lab_manifests
    )
    origins = [lab.target_origin for lab in labs]
    ids = [lab.lab_id for lab in labs]
    if len(set(ids)) != len(ids) or len(set(origins)) != len(origins):
        raise ValueError("duplicate lab ID or target origin")
    catalogue = ComponentCatalogue.model_validate_json(read(base / config.component_catalogue))
    by_id = {lab.lab_id: lab for lab in labs}
    for entry in catalogue.entries:
        lab = by_id.get(entry.lab_id)
        if lab is None or entry.validation_procedure_id not in {
            item.procedure_id for item in lab.validation_procedures
        }:
            raise ValueError(f"unresolved validation reference for component {entry.component_id}")
    notices = [
        "Structural validation only: lab isolation, read-only behavior, "
        "and enforcement NOT verified.",
        "Live execution unavailable: the run interface uses a mock executor; "
        "no live run engine or provider adapter.",
    ]
    if not (config.model.provider and config.model.model_id):
        notices.append("Provider and model execution are unconfigured.")
    for lab in labs:
        if not lab.ssrf.available:
            notices.append(f"SSRF unavailable for lab {lab.lab_id}.")
    return InspectionResult(
        configuration=config,
        files=tuple(identities),
        labs=labs,
        catalogue=catalogue,
        notices=tuple(notices),
    )
