"""Versioned laboratory policy descriptions; validation is not policy enforcement."""

import hashlib
import json
from typing import Annotated, Literal, Self
from urllib.parse import quote, urlsplit, urlunsplit

from pydantic import Field, JsonValue, field_validator, model_validator

from ctf_harness.contracts.base import Identifier, PositiveSeconds, Record, Sha256
from ctf_harness.contracts.enums import BrowserAssetSource, VulnerabilityClass
from ctf_harness.contracts.tasks import BrowserStep


def normalize_origin(value: str) -> str:
    """Return a comparable HTTP(S) origin, rejecting credentials and malformed ports."""
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("expected an absolute HTTP(S) URL with a hostname")
    if parts.username is not None or parts.password is not None:
        raise ValueError("embedded credentials are forbidden")
    host = parts.hostname.encode("idna").decode("ascii").lower()
    if any(char.isspace() for char in host) or "%" in host or "\\" in host:
        raise ValueError("invalid hostname")
    port = parts.port
    if port == 0:
        raise ValueError("port zero is forbidden")
    host = f"[{host}]" if ":" in host else host
    default = 80 if parts.scheme == "http" else 443
    suffix = f":{port}" if port is not None and port != default else ""
    return f"{parts.scheme}://{host}{suffix}"


def normalize_http_destination(value: str) -> str:
    """Return a canonical absolute HTTP(S) URL suitable for exact allowlisting."""
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("expected an absolute HTTP(S) URL with a hostname")
    if parts.username is not None or parts.password is not None or parts.fragment:
        raise ValueError("credentials and fragments are forbidden")
    if any(ord(char) <= 32 or ord(char) == 127 for char in value) or "\\" in value:
        raise ValueError("invalid destination")
    if "%" in parts.netloc or parts.hostname.endswith("."):
        raise ValueError("ambiguous destination authority")
    origin = normalize_origin(urlunsplit((parts.scheme, parts.netloc, "", "", "")))
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parts.query, safe="/%?:@!$&'()*+,;=-._~")
    return urlunsplit((*urlsplit(origin)[:2], path, query, ""))


class ProcedureReference(Record):
    procedure_id: Identifier
    revision: Identifier
    description: Identifier


class ValidationObservable(Record):
    observable_id: Identifier
    description: Identifier
    evidence_kind: Identifier
    expected: JsonValue


class ValidationProcedure(Record):
    procedure_id: Identifier
    revision: Identifier
    preconditions: tuple[Identifier, ...]
    action_template_ids: Annotated[tuple[Identifier, ...], Field(min_length=1)]
    observable_ids: Annotated[tuple[Identifier, ...], Field(min_length=1)]
    confirmation_rule: Identifier
    refutation_rule: Identifier
    inconclusive_rule: Identifier


class RequestRule(Record):
    method: Literal["GET", "POST"]
    path: str
    query: dict[Identifier, tuple[str, ...]] = Field(default_factory=dict)
    arbitrary_query: tuple[Identifier, ...] = ()
    form: dict[Identifier, tuple[str, ...]] = Field(default_factory=dict)
    arbitrary_form: tuple[Identifier, ...] = ()

    @model_validator(mode="after")
    def valid_rule(self) -> Self:
        if (
            not self.path.startswith("/")
            or any(c in self.path for c in "%?#\\")
            or "//" in self.path
            or any(part in {".", ".."} for part in self.path.split("/"))
            or any(not 33 <= ord(c) <= 126 for c in self.path)
            or (self.method == "GET" and self.form)
            or (self.method == "GET" and self.arbitrary_form)
            or any(not values for values in (*self.query.values(), *self.form.values()))
            or not set(self.query).isdisjoint(self.arbitrary_query)
            or not set(self.form).isdisjoint(self.arbitrary_form)
        ):
            raise ValueError("invalid request authorization rule")
        return self


IncidentalEffect = Literal[
    "lab_logs", "session_creation", "authentication_cookies", "request_counters"
]


class TemplateReview(Record):
    incidental_effects: tuple[IncidentalEffect, ...] = ()
    lab_id: Identifier
    lab_revision: Identifier
    template_id: Identifier
    template_revision: Identifier
    review_reference: Identifier
    template_sha256: Sha256


class ExternalAssetRule(Record):
    origin: Identifier
    source: BrowserAssetSource

    @field_validator("origin")
    @classmethod
    def normalized_origin(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.path not in {"", "/"} or parts.query or parts.fragment:
            raise ValueError("external asset origin must not contain a path, query, or fragment")
        return normalize_origin(value)


class ActionTemplate(Record):
    template_id: Identifier
    revision: Identifier
    description: Identifier
    methods: Annotated[tuple[Literal["GET", "POST"], ...], Field(min_length=1)]
    endpoint_paths: Annotated[tuple[Identifier, ...], Field(min_length=1)]
    parameter_constraints: dict[str, JsonValue]
    browser_steps: tuple[dict[str, JsonValue], ...]
    expected_side_effects: tuple[Identifier, ...]
    review_reference: Identifier
    enabled: bool = False
    request_rules: tuple[RequestRule, ...] = ()
    browser_sequence: tuple[BrowserStep, ...] = ()
    external_assets: tuple[ExternalAssetRule, ...] = ()
    allowed_vulnerability_classes: tuple[VulnerabilityClass, ...] = ()
    ssrf_destination_fields: tuple[Identifier, ...] = ()

    def review_digest(self) -> str:
        payload = self.model_dump(mode="json", exclude={"enabled"})
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(canonical.encode("ascii")).hexdigest()

    @model_validator(mode="after")
    def valid_authorization(self) -> Self:
        if len(self.allowed_vulnerability_classes) != len(set(self.allowed_vulnerability_classes)):
            raise ValueError("duplicate allowed vulnerability class")
        if self.enabled and (
            not self.request_rules
            or any(
                rule.method not in self.methods or rule.path not in self.endpoint_paths
                for rule in self.request_rules
            )
        ):
            raise ValueError("enabled template requires consistent request rules")
        asset_rules = [(rule.origin, rule.source) for rule in self.external_assets]
        if len(asset_rules) != len(set(asset_rules)):
            raise ValueError("duplicate external asset rule")
        if self.ssrf_destination_fields:
            request_fields = {
                name
                for rule in self.request_rules
                for name in (
                    *rule.query,
                    *rule.arbitrary_query,
                    *rule.form,
                    *rule.arbitrary_form,
                )
            }
            if not set(self.ssrf_destination_fields) <= request_fields:
                raise ValueError("SSRF destination field is not requestable")
            if VulnerabilityClass.SSRF not in self.allowed_vulnerability_classes:
                raise ValueError("SSRF destination field requires an SSRF-capable template")
        return self


class SSRFPolicy(Record):
    available: bool
    allowed_destinations: tuple[Identifier, ...]
    enforcement_procedure_id: Identifier | None

    @field_validator("allowed_destinations")
    @classmethod
    def normalized_destinations(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(normalize_http_destination(value) for value in values)
        if len(normalized) != len(set(normalized)):
            raise ValueError("duplicate SSRF destination")
        return normalized

    @model_validator(mode="after")
    def coherent_availability(self) -> Self:
        configured = bool(self.allowed_destinations and self.enforcement_procedure_id)
        if self.available != configured:
            raise ValueError(
                "SSRF availability requires both destinations and enforcement, "
                "or neither when unavailable"
            )
        return self


class DockerLabConfiguration(Record):
    compose_file: Identifier
    project_prefix: Identifier
    services: tuple[Identifier, ...]
    health_path: Identifier
    startup_seconds: PositiveSeconds


class LabManifest(Record):
    schema_version: Literal["2"] = "2"
    lab_id: Identifier
    agent_label: Identifier
    revision: Identifier
    target_origin: Identifier
    network_id: Identifier
    ssrf: SSRFPolicy
    supported_vulnerability_classes: tuple[VulnerabilityClass, ...] = (
        VulnerabilityClass.RECONNAISSANCE,
    )
    docker: DockerLabConfiguration | None = None
    action_templates: tuple[ActionTemplate, ...]
    template_reviews: tuple[TemplateReview, ...] = ()
    observables: tuple[ValidationObservable, ...]
    validation_procedures: tuple[ValidationProcedure, ...]
    procedures: tuple[ProcedureReference, ...]
    reset_procedure_id: Identifier
    initial_state_procedure_id: Identifier

    @field_validator("target_origin")
    @classmethod
    def origin_only(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.path not in {"", "/"} or parts.query or parts.fragment:
            raise ValueError("target_origin must not contain a path, query, or fragment")
        return normalize_origin(value)

    @model_validator(mode="after")
    def references_resolve(self) -> Self:
        if len(self.supported_vulnerability_classes) != len(
            set(self.supported_vulnerability_classes)
        ):
            raise ValueError("duplicate supported vulnerability class")
        if VulnerabilityClass.SSRF in self.supported_vulnerability_classes and (
            not self.ssrf.available
            or not any(template.ssrf_destination_fields for template in self.action_templates)
        ):
            raise ValueError("supported SSRF requires an available probe template")
        groups = (
            (self.action_templates, "template_id"),
            (self.observables, "observable_id"),
            (self.validation_procedures, "procedure_id"),
            (self.procedures, "procedure_id"),
        )
        all_ids: set[str] = set()
        for records, key in groups:
            for record in records:
                identifier = str(getattr(record, key))
                if identifier in all_ids:
                    raise ValueError(f"duplicate manifest ID: {identifier}")
                all_ids.add(identifier)
        reviews = {(r.template_id, r.template_revision): r for r in self.template_reviews}
        if len(reviews) != len(self.template_reviews):
            raise ValueError("duplicate template review")
        for template in self.action_templates:
            if not template.allowed_vulnerability_classes:
                raise ValueError(
                    f"template {template.template_id} requires an allowed vulnerability class"
                )
            if not set(template.allowed_vulnerability_classes) <= set(
                self.supported_vulnerability_classes
            ):
                raise ValueError(
                    f"template {template.template_id} has an unsupported vulnerability class"
                )
            if template.ssrf_destination_fields and not self.ssrf.available:
                raise ValueError("SSRF destination field requires available SSRF policy")
            if not template.enabled:
                continue
            review = reviews.get((template.template_id, template.revision))
            if (
                review is None
                or (review.lab_id, review.lab_revision) != (self.lab_id, self.revision)
                or review.review_reference != template.review_reference
                or review.incidental_effects != template.expected_side_effects
                or review.template_sha256 != template.review_digest()
            ):
                raise ValueError(f"missing or stale read-only review for {template.template_id}")
        templates = {item.template_id for item in self.action_templates}
        observables = {item.observable_id for item in self.observables}
        procedures = {item.procedure_id for item in self.procedures}
        required = {self.reset_procedure_id, self.initial_state_procedure_id}
        if self.ssrf.enforcement_procedure_id:
            required.add(self.ssrf.enforcement_procedure_id)
        if not required <= procedures:
            raise ValueError(f"unresolved procedure references: {sorted(required - procedures)}")
        for validation in self.validation_procedures:
            if not set(validation.action_template_ids) <= templates:
                raise ValueError(f"unresolved templates in {validation.procedure_id}")
            if not set(validation.observable_ids) <= observables:
                raise ValueError(f"unresolved observables in {validation.procedure_id}")
        return self


class ComponentEntry(Record):
    component_id: Identifier
    name: Identifier
    affected_versions: Identifier
    advisory_reference: Identifier
    lab_id: Identifier
    validation_procedure_id: Identifier


class ComponentCatalogue(Record):
    schema_version: Literal["1"] = "1"
    catalogue_id: Identifier
    revision: Identifier
    entries: tuple[ComponentEntry, ...]

    @model_validator(mode="after")
    def unique_components(self) -> Self:
        ids = [entry.component_id for entry in self.entries]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate component ID")
        return self
