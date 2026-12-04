"""LangChain adapter for OpenAI-compatible chat-completions endpoints."""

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

from ctf_harness.config import Limits, ModelConfiguration
from ctf_harness.ports import ModelProviderError, ModelRequest, ModelResponse
from ctf_harness.secrets import resolve_credential


class OpenAICompatibleModel:
    def __init__(self, configuration: ModelConfiguration, limits: Limits) -> None:
        if (
            configuration.provider != "openai-compatible"
            or configuration.model_id is None
            or configuration.credential_reference is None
        ):
            raise ValueError("openai_compatible_model_unconfigured")
        api_key = resolve_credential(configuration.credential_reference)
        model_kwargs: dict[str, Any] = {}
        if configuration.structured_output == "json_object":
            model_kwargs["response_format"] = {"type": "json_object"}
        self.model_id = configuration.model_id
        self.chat = ChatOpenAI(
            model=configuration.model_id,
            api_key=cast(Any, api_key),
            base_url=configuration.base_url,
            timeout=limits.model_call_seconds,
            max_retries=0,
            model_kwargs=model_kwargs,
        )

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
        content = response.content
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

    async def invoke(self, request: ModelRequest) -> ModelResponse:
        bound = self.chat.bind(max_tokens=request.max_output_tokens)
        try:
            response = await bound.ainvoke(
                self._messages(request),
                config=cast(Any, {"timeout": request.timeout_seconds}),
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
        usage = dict(response.usage_metadata or {})
        return ModelResponse(
            content=self._content(response),
            model_id=self.model_id,
            usage=usage,
        )
