"""LangChain adapter for OpenAI-compatible chat-completions endpoints."""

import json
from collections.abc import Sequence
from typing import Any, cast

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI
from openai import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    AuthenticationError,
    BadRequestError,
    PermissionDeniedError,
    RateLimitError,
)
from pydantic import BaseModel

from ctf_harness.config import Limits, ModelConfiguration
from ctf_harness.contracts.tasks import (
    PlannerDecisionOutput,
    WorkerPreparationOutput,
    WorkerResultOutput,
)
from ctf_harness.ports import ModelProviderError, ModelRequest, ModelResponse
from ctf_harness.secrets import resolve_credential

_OUTPUT_SCHEMAS: dict[str, tuple[type[BaseModel], bool]] = {
    "PlannerDecision": (PlannerDecisionOutput, False),
    "WorkerPreparation": (WorkerPreparationOutput, True),
    "WorkerResult": (WorkerResultOutput, True),
}


class OpenAICompatibleModel:
    def __init__(self, configuration: ModelConfiguration, limits: Limits) -> None:
        if (
            configuration.provider != "openai-compatible"
            or configuration.model_id is None
            or configuration.credential_reference is None
        ):
            raise ValueError("openai_compatible_model_unconfigured")
        api_key = resolve_credential(configuration.credential_reference)
        self.model_id = configuration.model_id
        self.chat = ChatOpenAI(
            model=configuration.model_id,
            api_key=cast(Any, api_key),
            base_url=configuration.base_url,
            timeout=limits.model_call_seconds,
            max_retries=0,
            use_responses_api=False,
        )
        self.reasoning_effort_placement = configuration.reasoning_effort_placement

    @staticmethod
    def _messages(request: ModelRequest) -> Sequence[Any]:
        messages: list[Any] = []
        for message in request.messages:
            if message.role == "system":
                messages.append(SystemMessage(content=message.content))
            elif message.role == "user":
                messages.append(HumanMessage(content=message.content))
            elif message.role == "assistant":
                messages.append(AIMessage(content=message.content))
            else:
                raise ValueError("unsupported_model_message_role")
        return messages

    @staticmethod
    def _content(response: Any) -> str:
        content = getattr(response, "content", None)
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            parts: list[str] = []
            for block in content:
                if isinstance(block, str):
                    parts.append(block)
                elif isinstance(block, dict) and isinstance(block.get("text"), str):
                    parts.append(block["text"])
            if parts:
                return "".join(parts)
        raise ValueError("unsupported_model_response_content")

    @classmethod
    def _raw_content(cls, response: Any) -> str:
        content = cls._content(response)
        if content.strip():
            return content
        tool_calls = getattr(response, "tool_calls", None)
        if isinstance(tool_calls, list) and tool_calls:
            tool_call = tool_calls[0]
            if isinstance(tool_call, dict):
                arguments = tool_call.get("args")
                if isinstance(arguments, BaseModel):
                    return arguments.model_dump_json()
                if arguments is not None:
                    try:
                        return json.dumps(
                            arguments,
                            ensure_ascii=True,
                            separators=(",", ":"),
                            sort_keys=True,
                        )
                    except (TypeError, ValueError):
                        pass
        raise ValueError("unsupported_model_response_content")

    async def invoke(self, request: ModelRequest) -> ModelResponse:
        output_schema = _OUTPUT_SCHEMAS.get(request.output_schema_id)
        if output_schema is None:
            raise ModelProviderError("model_output_schema_unknown")
        schema, strict = output_schema
        structured_kwargs: dict[str, Any] = {
            "method": "function_calling",
            "strict": strict,
            "include_raw": True,
            "max_tokens": request.max_output_tokens,
        }
        if request.reasoning_effort is not None:
            if self.reasoning_effort_placement == "top_level":
                structured_kwargs["reasoning_effort"] = request.reasoning_effort
            else:
                structured_kwargs["extra_body"] = {
                    "chat_template_kwargs": {
                        "reasoning_effort": request.reasoning_effort,
                    }
                }
        structured = self.chat.with_structured_output(schema, **structured_kwargs)
        try:
            result = cast(
                Any,
                await structured.ainvoke(
                    self._messages(request),
                    config=cast(Any, {"timeout": request.timeout_seconds}),
                ),
            )
        except APITimeoutError:
            raise ModelProviderError("model_timeout") from None
        except (AuthenticationError, PermissionDeniedError):
            raise ModelProviderError("model_authentication_failed") from None
        except RateLimitError:
            raise ModelProviderError("model_rate_limited") from None
        except BadRequestError:
            raise ModelProviderError("model_request_rejected") from None
        except APIConnectionError:
            raise ModelProviderError("model_connection_failed") from None
        except APIStatusError:
            raise ModelProviderError("model_api_error") from None
        if not isinstance(result, dict):
            raise ModelProviderError("model_structured_output_failed")
        raw = result.get("raw")
        parsed = result.get("parsed")
        usage = dict(getattr(raw, "usage_metadata", {}) or {})
        if result.get("parsing_error") is None and isinstance(parsed, BaseModel):
            try:
                if isinstance(parsed, PlannerDecisionOutput):
                    content = parsed.decision.model_dump_json()
                elif isinstance(parsed, WorkerPreparationOutput):
                    content = parsed.to_preparation().model_dump_json()
                elif isinstance(parsed, WorkerResultOutput):
                    content = parsed.to_result().model_dump_json()
                else:
                    raise ValueError("unsupported structured output")
            except ValueError:
                try:
                    content = self._raw_content(raw)
                except ValueError:
                    raise ModelProviderError("model_structured_output_failed") from None
        else:
            try:
                content = self._raw_content(raw)
            except ValueError:
                raise ModelProviderError("model_structured_output_failed") from None
        return ModelResponse(
            content=content,
            model_id=self.model_id,
            usage=usage,
        )
