"""Opaque credential references resolved only at runtime."""

import os
import re


class CredentialResolutionError(RuntimeError):
    """A sanitized credential-resolution failure."""


def resolve_credential(reference: str) -> str:
    prefix, separator, name = reference.partition(":")
    if prefix != "env" or not separator or not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
        raise CredentialResolutionError("credential_reference_invalid")
    value = os.environ.get(name)
    if not value:
        raise CredentialResolutionError("credential_unavailable")
    return value
