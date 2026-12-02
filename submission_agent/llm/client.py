from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.catalog import estimate_cost_cny, safe_reasoning_effort
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.llm")

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", flags=re.DOTALL | re.IGNORECASE)
_THINK_UNCLOSED_RE = re.compile(r"<think>.*$", flags=re.DOTALL | re.IGNORECASE)
_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", flags=re.DOTALL | re.IGNORECASE)
_UNSUPPORTED_MODEL_RE = re.compile(
    r"model.*(?:not\s+found|does\s+not\s+exist|unsupported|not\s+supported|unavailable|invalid)"
    r"|(?:supported\s+api\s+model\s+names|unknown\s+model|model_not_found)",
    re.IGNORECASE,
)


def _is_unsupported_model_error(status: int, detail: str) -> bool:
    if status == 404 and "model" in detail.lower():
        return True
    return status in (400, 404) and bool(_UNSUPPORTED_MODEL_RE.search(detail))


@dataclass(slots=True)
class LLMResponse:
    content: str
    model: str
    reasoning_effort: str
    prompt_tokens: int
    completion_tokens: int
    cost_cny: float
    raw_json: dict[str, Any] | None = None


class OpenAICompatClient:
    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        budget: BudgetTracker,
        timeout_seconds: float = 60.0,
        max_retries: int = 2,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.budget = budget
        self.timeout_seconds = float(timeout_seconds)
        self.max_retries = max(0, int(max_retries))
        self.unavailable_models: set[str] = set()
        self._stream_supported = True

    def _endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return f"{self.base_url}/chat/completions"

    def chat_completion(
        self,
        *,
        model: str,
        messages: list[dict[str, str]],
        reasoning_effort: str = "low",
        max_tokens: int = 2400,
        temperature: float | None = 0.0,
        scenario_budget_remaining_cny: float | None = None,
        max_wait_seconds: float | None = None,
    ) -> LLMResponse | None:
        model_key = model.strip().lower()
        if model_key in self.unavailable_models:
            return None
        safe_effort = safe_reasoning_effort(model, reasoning_effort)

        approx_in_tokens = max(100, sum(len(m.get("content", "")) for m in messages) // 3)
        effort_out_cap = 4200 if safe_effort in {"high", "max"} else (2400 if safe_effort == "medium" else 1600)
        expected_out_tokens = min(max_tokens, effort_out_cap)
        est_cost = estimate_cost_cny(model, approx_in_tokens, expected_out_tokens)
        if not self.budget.can_spend(est_cost):
            logger.warning(
                "Skipping LLM call: global budget/time exhausted (spent=%.4f CNY, rem_s=%.1f)",
                self.budget.spent_cny,
                self.budget.remaining_seconds,
            )
            return None
        if scenario_budget_remaining_cny is not None and est_cost > scenario_budget_remaining_cny:
            logger.warning(
                "Skipping LLM call: estimated cost %.4f CNY exceeds scenario budget %.4f CNY",
                est_cost,
                scenario_budget_remaining_cny,
            )
            return None

        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "reasoning_effort": safe_effort,
            "max_tokens": max_tokens,
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        if temperature is not None and safe_effort == "none":
            payload["temperature"] = temperature

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key}",
        }

        last_err = ""
        use_stream = self._stream_supported
        include_effort = True
        for attempt in range(self.max_retries + 2):
            remaining_cap = self.budget.remaining_seconds - 5.0
            if max_wait_seconds is not None:
                remaining_cap = min(remaining_cap, max_wait_seconds)
            req_timeout = min(self.timeout_seconds, remaining_cap)
            if req_timeout <= 5.0:
                logger.warning("Skipping LLM call: insufficient remaining time (%.1fs).", req_timeout)
                return None

            req_payload = dict(payload)
            if not use_stream:
                req_payload.pop("stream", None)
                req_payload.pop("stream_options", None)
            if not include_effort:
                req_payload.pop("reasoning_effort", None)
            body_bytes = json.dumps(req_payload, ensure_ascii=False).encode("utf-8")

            request = urllib.request.Request(
                self._endpoint(),
                data=body_bytes,
                headers=headers,
                method="POST",
            )
            sock_timeout = min(40.0, req_timeout) if use_stream else req_timeout
            deadline = time.monotonic() + req_timeout
            try:
                with urllib.request.urlopen(request, timeout=sock_timeout) as resp:
                    ctype = ""
                    if hasattr(resp, "headers") and resp.headers is not None:
                        ctype = str(resp.headers.get("Content-Type") or "").lower()
                    reasoning_chars = 0
                    if use_stream and "text/event-stream" in ctype:
                        content, reasoning_chars, usage = _read_sse_stream(resp, deadline=deadline)
                    else:
                        raw_text = resp.read().decode("utf-8", errors="replace")
                        if raw_text.lstrip().startswith("data:"):
                            content, reasoning_chars, usage = _parse_sse_text(raw_text)
                        else:
                            data = json.loads(raw_text)
                            choices = data.get("choices") or []
                            content = ""
                            if choices and isinstance(choices[0], dict):
                                msg = choices[0].get("message") or {}
                                content = str(msg.get("content") or "")
                                r_txt = str(msg.get("reasoning_content") or msg.get("reasoning") or "")
                                reasoning_chars = len(r_txt)
                            usage = data.get("usage") or {}
                prompt_tokens = int(usage.get("prompt_tokens") or approx_in_tokens)
                completion_tokens = _resolve_completion_tokens(
                    usage=usage,
                    content=content,
                    reasoning_chars=reasoning_chars,
                    effort=safe_effort,
                )
                cost_cny = self.budget.record_usage(model, prompt_tokens, completion_tokens)
                return LLMResponse(
                    content=content,
                    model=model,
                    reasoning_effort=safe_effort,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    cost_cny=cost_cny,
                    raw_json=extract_json_object(content),
                )
            except urllib.error.HTTPError as err:
                status = err.code
                detail = ""
                try:
                    detail = err.read(240).decode("utf-8", errors="replace").replace("\n", " ").strip()
                except Exception:
                    detail = ""
                last_err = f"HTTP {status}" + (f" ({detail})" if detail else "")
                if (
                    use_stream
                    and status in (400, 422)
                    and ("stream" in detail.lower() or "include_usage" in detail.lower())
                ):
                    use_stream = False
                    self._stream_supported = False
                    continue
                if include_effort and status in (400, 422) and "reasoning_effort" in detail.lower():
                    include_effort = False
                    continue
                if 400 <= status < 500 and status != 429:
                    if _is_unsupported_model_error(status, detail):
                        self.unavailable_models.add(model_key)
                        logger.warning(
                            "Marking model=%s unavailable for remainder of run (%s)",
                            model,
                            last_err,
                        )
                    else:
                        logger.warning(
                            "LLM request failed with non-retryable %s (model=%s, effort=%s)",
                            last_err,
                            model,
                            safe_effort,
                        )
                    return None
            except TimeoutError as err:
                last_err = f"{type(err).__name__}: {err}"
                self.budget.record_usage(model, approx_in_tokens, expected_out_tokens)
                break
            except (urllib.error.URLError, json.JSONDecodeError, OSError) as err:
                last_err = f"{type(err).__name__}: {err}"
                if isinstance(err, urllib.error.URLError) and isinstance(err.reason, TimeoutError):
                    self.budget.record_usage(model, approx_in_tokens, expected_out_tokens)
                    break

            if attempt < self.max_retries:
                backoff = min(8.0, 1.5 * (2**attempt))
                logger.info("Retrying LLM call (%d/%d) after %s", attempt + 1, self.max_retries, last_err)
                time.sleep(backoff)

        logger.warning("LLM call failed after retries (model=%s, err=%s)", model, last_err)
        return None


def _resolve_completion_tokens(
    *,
    usage: dict[str, Any],
    content: str,
    reasoning_chars: int,
    effort: str,
) -> int:
    raw_comp = int(usage.get("completion_tokens") or 0)
    details = usage.get("completion_tokens_details")
    reason_tok = int(details.get("reasoning_tokens") or 0) if isinstance(details, dict) else 0
    if raw_comp > 0:
        return max(raw_comp, reason_tok)
    char_est = max(1, (len(content) + reasoning_chars) // 3)
    if reasoning_chars == 0 and effort != "none":
        floor = 1200 if effort in {"high", "max"} else 600
        return max(char_est, floor)
    return char_est


def _extract_delta_pieces(chunk: dict[str, Any]) -> tuple[str, int]:
    choices = chunk.get("choices")
    if not (isinstance(choices, list) and choices and isinstance(choices[0], dict)):
        return "", 0
    delta = choices[0].get("delta")
    if not isinstance(delta, dict):
        return "", 0
    piece = delta.get("content")
    text = piece if isinstance(piece, str) else ""
    r_piece = delta.get("reasoning_content") or delta.get("reasoning")
    r_len = len(r_piece) if isinstance(r_piece, str) else 0
    return text, r_len


def _parse_sse_text(raw_text: str) -> tuple[str, int, dict[str, Any]]:
    parts: list[str] = []
    reasoning_chars = 0
    usage: dict[str, Any] = {}
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line.startswith("data:"):
            continue
        payload_str = line[5:].strip()
        if not payload_str or payload_str == "[DONE]":
            break
        try:
            chunk = json.loads(payload_str)
        except json.JSONDecodeError:
            continue
        if isinstance(chunk.get("usage"), dict) and chunk["usage"]:
            usage = chunk["usage"]
        text, r_len = _extract_delta_pieces(chunk)
        if text:
            parts.append(text)
        reasoning_chars += r_len
    return "".join(parts), reasoning_chars, usage


def _read_sse_stream(resp: Any, *, deadline: float) -> tuple[str, int, dict[str, Any]]:
    parts: list[str] = []
    reasoning_chars = 0
    usage: dict[str, Any] = {}
    for raw_line in resp:
        if time.monotonic() > deadline:
            raise TimeoutError("SSE stream exceeded request deadline")
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line.startswith("data:"):
            continue
        payload_str = line[5:].strip()
        if not payload_str or payload_str == "[DONE]":
            break
        try:
            chunk = json.loads(payload_str)
        except json.JSONDecodeError:
            continue
        if isinstance(chunk.get("usage"), dict) and chunk["usage"]:
            usage = chunk["usage"]
        text, r_len = _extract_delta_pieces(chunk)
        if text:
            parts.append(text)
        reasoning_chars += r_len
    return "".join(parts), reasoning_chars, usage


def strip_thinking_tags(text: str) -> str:
    cleaned = _THINK_BLOCK_RE.sub("", text)
    if "<think>" in cleaned.lower():
        cleaned = _THINK_UNCLOSED_RE.sub("", cleaned)
    return cleaned.strip()


def extract_json_object(text: str) -> dict[str, Any] | None:
    if not text:
        return None
    stripped = strip_thinking_tags(text)
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    block_match = _JSON_BLOCK_RE.search(stripped)
    if block_match:
        try:
            parsed = json.loads(block_match.group(1))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(stripped[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return None
