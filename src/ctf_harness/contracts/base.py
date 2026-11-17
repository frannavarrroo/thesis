"""Shared serialization and validation rules."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Identifier = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
PositiveInt = Annotated[int, Field(strict=True, gt=0)]
Counter = Annotated[int, Field(strict=True, ge=0)]
PositiveSeconds = Annotated[float, Field(strict=True, gt=0, allow_inf_nan=False)]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class Record(BaseModel):
    """Immutable attributes, explicit unknown-field rejection, JSON-friendly values.

    Frozen models prevent attribute reassignment, not mutation of nested dictionaries.
    Future controller code must validate a new snapshot instead of mutating a record.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, validate_default=True)
