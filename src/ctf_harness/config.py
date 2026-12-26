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
from ctf_harness.contracts.model import ReasoningEffort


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
    worker_model_id: Identifier | None = None
    base_url: Identifier | None = None
    mutable_alias: bool = False
    tokenizer: Literal["utf8-byte-ceiling-v1"]
    truncation_algorithm: Literal["drop-oldest-items-v1"]
    structured_output: Literal["function_calling"] = "function_calling"
    planner_reasoning_effort: ReasoningEffort = "medium"
    worker_reasoning_effort: ReasoningEffort = "none"
    reasoning_effort_placement: Literal["top_level", "qwen_chat_template"] = "top_level"
    parameters: dict[str, JsonValue]
    credential_reference: Identifier | None = None

    @property
    def effective_worker_model_id(self) -> str | None:
        return self.worker_model_id or self.model_id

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

    @model_validator(mode="after")
    def supported_reasoning_efforts(self) -> Self:
        efforts = {self.planner_reasoning_effort, self.worker_reasoning_effort}
        if self.reasoning_effort_placement == "top_level" and "off" in efforts:
            raise ValueError("top-level reasoning effort does not support off")
        if self.reasoning_effort_placement == "qwen_chat_template" and "medium" in efforts:
            raise ValueError("Qwen chat-template reasoning effort does not support medium")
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
    live_execution_available: bool = False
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
    file_cache: dict[Path, bytes] = {}

    def read(file: Path) -> bytes:
        resolved = file.resolve(strict=True)
        if resolved not in file_cache:
            data = resolved.read_bytes()
            file_cache[resolved] = data
            identities.append(
                FileIdentity(path=str(resolved), sha256=hashlib.sha256(data).hexdigest())
            )
        return file_cache[resolved]

    config = DeploymentConfiguration.model_validate(tomllib.loads(read(path).decode("utf-8")))
    base = path.resolve().parent
    labs_list: list[LabManifest] = []
    for reference in config.lab_manifests:
        manifest_path = (base / reference).resolve()
        lab = LabManifest.model_validate_json(read(manifest_path))
        if lab.docker is not None:
            compose_path = (manifest_path.parent / lab.docker.compose_file).resolve()
            read(compose_path)
        labs_list.append(lab)
    labs = tuple(labs_list)
    ids = [lab.lab_id for lab in labs]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate lab ID")
    labels = [lab.agent_label for lab in labs]
    if len(set(labels)) != len(labels):
        raise ValueError("duplicate agent label")
    path_owners: dict[tuple[str, str], str] = {}
    for lab in labs:
        for template in lab.action_templates:
            if not template.enabled:
                continue
            for target_path in template.endpoint_paths:
                key = (lab.target_origin, target_path)
                owner = path_owners.get(key)
                if owner is not None and owner != lab.lab_id:
                    raise ValueError(
                        f"duplicate target path for shared origin: {lab.target_origin}{target_path}"
                    )
                path_owners[key] = lab.lab_id
    catalogue = ComponentCatalogue.model_validate_json(read(base / config.component_catalogue))
    by_id = {lab.lab_id: lab for lab in labs}
    for entry in catalogue.entries:
        component_lab = by_id.get(entry.lab_id)
        if component_lab is None or entry.validation_procedure_id not in {
            item.procedure_id for item in component_lab.validation_procedures
        }:
            raise ValueError(f"unresolved validation reference for component {entry.component_id}")
    live = bool(
        config.model.provider
        and config.model.model_id
        and config.model.tokenizer
        and config.model.credential_reference
    )
    notices = [
        "Structural validation only: lab isolation, read-only behavior, "
        "and enforcement NOT verified.",
    ]
    if not live:
        notices.append("Live execution unavailable: provider/model settings are incomplete.")
    else:
        notices.append("Live credentials and Docker access are checked only when execution starts.")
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
        live_execution_available=live,
    )
