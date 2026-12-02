from __future__ import annotations

import http.client
import json
import re
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.catalog import get_model_spec, minimum_call_seconds, safe_reasoning_effort
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.llm")

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", flags=re.DOTALL | re.IGNORECASE)
_THINK_UNCLOSED_RE = re.compile(r"<think>.*$", flags=re.DOTALL | re.IGNORECASE)
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")
_EXPECTED_JSON_KEYS = frozenset({"verdict", "selected_clusters", "confirmed_clusters", "tactics"})
_UNSUPPORTED_MODEL_RE = re.compile(
    r"model.*(?:not\s+found|does\s+not\s+exist|unsupported|not\s+supported|unavailable|invalid)"
    r"|(?:supported\s+api\s+model\s+names|unknown\s+model|model_not_found)",
    re.IGNORECASE,
)


def _model_provider_group(model_name: str) -> str:
    base = model_name.strip().lower().rsplit("/", 1)[-1]
    if base.startswith("hy"):
        return "tencent"
    return "cloudrouter"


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
    reasoning_chars: int = 0
    latency_seconds: float = 0.0


class _SSEDeadlineError(TimeoutError):
    def __init__(self, message: str, *, reasoning_chars: int, content_chars: int, usage: dict) -> None:
        super().__init__(message)
        self.reasoning_chars = reasoning_chars
        self.content_chars = content_chars
        self.usage = usage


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
        self._provider_cooldown_until: dict[str, float] = {}
        self._stream_supported = True
        self.last_call_timed_out: bool = False
        self.last_call_budget_denied = False

    def is_provider_cooling(self, model_name: str) -> bool:
        grp = _model_provider_group(model_name)
        until = self._provider_cooldown_until.get(grp, 0.0)
        return time.monotonic() < until

    def _mark_provider_cooling(self, model_name: str, seconds: float = 20.0) -> None:
        grp = _model_provider_group(model_name)
        self._provider_cooldown_until[grp] = time.monotonic() + seconds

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
        max_tokens: int = 4096,
        temperature: float | None = 0.0,
        scenario_name: str | None = None,
        scenario_budget_cny: float | None = None,
        scenario_budget_remaining_cny: float | None = None,
        remaining_scenarios: int = 1,
        max_wait_seconds: float | None = None,
        escalated: bool = False,
        min_average_seconds: float = 0.0,
        min_window_seconds: float = 0.0,
        single_attempt: bool = False,
    ) -> LLMResponse | None:
        self.last_call_timed_out = False
        self.last_call_budget_denied = False
        model_key = model.strip().lower()
        if model_key in self.unavailable_models or type(max_tokens) is not int or max_tokens <= 0:
            return None
        safe_effort = safe_reasoning_effort(model, reasoning_effort)
        minimum_seconds = max(min_window_seconds, minimum_call_seconds(model, safe_effort, escalated=escalated))
        call_deadline = time.monotonic() + max_wait_seconds if max_wait_seconds is not None else None

        def remaining_window() -> float:
            seconds = self.budget.remaining_seconds
            return min(seconds, call_deadline - time.monotonic()) if call_deadline is not None else seconds

        def enough_average_time(after: float = 0.0) -> bool:
            return self.budget.remaining_seconds - after >= min_average_seconds * max(1, remaining_scenarios)

        if scenario_budget_remaining_cny is not None:
            # An older caller can supply only a relative allowance. Anchor it once so
            # retries all draw from the same envelope, including failed billable attempts.
            relative_limit = self.budget.scenario_spent_cny(scenario_name) + max(
                0.0, scenario_budget_remaining_cny,
            )
            scenario_budget_cny = (relative_limit if scenario_budget_cny is None
                                   else min(scenario_budget_cny, relative_limit))

        # Estimate compact telemetry at three UTF-8 bytes per token. Keep the byte
        # bound separately for billing when a dispatched request returns no usage.
        byte_count = len(json.dumps(messages, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        framing = 16 * len(messages) + 32
        approx_in_tokens = max(100, (byte_count + 2) // 3 + framing)
        input_upper_bound = max(100, byte_count + framing)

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
        retry_count = 0
        compat_switches = 0
        base_timeout = max(self.timeout_seconds, 160.0) if safe_effort in {"high", "max"} else self.timeout_seconds
        retries = 0 if single_attempt else self.max_retries
        while retry_count <= retries and compat_switches <= (0 if single_attempt else 2):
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
            window = remaining_window()
            remaining_cap = window - 5.0
            req_timeout = min(base_timeout, remaining_cap)
            if not enough_average_time() or window < minimum_seconds or req_timeout <= 5.0:
                logger.info("Skipping model=%s effort=%s with %.1fs remaining (requires %.1fs)",
                            model, safe_effort, window, minimum_seconds)
                return None
            sock_timeout = min(40.0, req_timeout) if use_stream else req_timeout
            req_start = time.monotonic()
            deadline = req_start + req_timeout
            content_grace = min(25.0, max(0.0, remaining_cap - req_timeout))
            reservation = self.budget.reserve(
                model, approx_in_tokens, req_payload["max_tokens"], scenario_name=scenario_name,
                reasoning_effort=safe_effort if include_effort else get_model_spec(model).default_effort,
                scenario_budget_cny=scenario_budget_cny, remaining_scenarios=remaining_scenarios,
                min_remaining_seconds=minimum_seconds, prompt_token_bound=input_upper_bound,
            )
            if reservation is None:
                self.last_call_budget_denied = True
                logger.info("Skipping model=%s: insufficient time or budget (estimated input=%d, "
                            "effort=%s, output limit=%d)", model, approx_in_tokens, safe_effort, max_tokens)
                return None
            try:
                with urllib.request.urlopen(request, timeout=sock_timeout) as resp:
                    ctype = ""
                    if hasattr(resp, "headers") and resp.headers is not None:
                        ctype = str(resp.headers.get("Content-Type") or "").lower()
                    reasoning_chars = 0
                    if use_stream and "text/event-stream" in ctype:
                        content, reasoning_chars, usage = _read_sse_stream(
                            resp,
                            deadline=deadline,
                            content_grace_seconds=content_grace,
                        )
                    else:
                        raw_text = resp.read().decode("utf-8", errors="replace")
                        if raw_text.lstrip().startswith("data:"):
                            content, reasoning_chars, usage = _parse_sse_text(raw_text)
                        else:
                            data = json.loads(raw_text)
                            if not isinstance(data, dict):
                                raise ValueError("expected a completion response object")
                            choices = data.get("choices") or []
                            content = ""
                            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                                msg = choices[0].get("message") or {}
                                if not isinstance(msg, dict):
                                    raise ValueError("expected a completion message object")
                                content = str(msg.get("content") or "")
                                r_txt = str(msg.get("reasoning_content") or msg.get("reasoning") or "")
                                reasoning_chars = len(r_txt)
                            usage = data.get("usage") or {}
                prompt_tokens, completion_tokens = _billable_tokens(usage, input_upper_bound, max_tokens)
                latency_s = time.monotonic() - req_start
                cost_cny = self.budget.settle(
                    reservation, prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
                )
                logger.info(
                    "LLM ok: model=%s effort=%s pt=%d ct=%d r_chars=%d c_chars=%d dt=%.1fs cost=%.4f",
                    model,
                    safe_effort,
                    prompt_tokens,
                    completion_tokens,
                    reasoning_chars,
                    len(content),
                    latency_s,
                    cost_cny,
                )
                return LLMResponse(
                    content=content,
                    model=model,
                    reasoning_effort=safe_effort,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    cost_cny=cost_cny,
                    raw_json=extract_json_object(content),
                    reasoning_chars=reasoning_chars,
                    latency_seconds=round(latency_s, 2),
                )
            except urllib.error.HTTPError as err:
                status = err.code
                if 400 <= status < 500 and status not in (408, 499):
                    self.budget.release(reservation)
                detail = ""
                try:
                    with err:
                        detail = err.read(240).decode("utf-8", errors="replace").replace("\n", " ").strip()
                except Exception:
                    detail = ""
                last_err = f"HTTP {status}" + (f" ({detail})" if detail else "")
                if status in (408, 504):
                    self.last_call_timed_out = True
                    break
                if (
                    use_stream
                    and status in (400, 422)
                    and ("stream" in detail.lower() or "include_usage" in detail.lower())
                ):
                    use_stream = False
                    self._stream_supported = False
                    compat_switches += 1
                    continue
                if include_effort and status in (400, 422) and "reasoning_effort" in detail.lower():
                    include_effort = False
                    compat_switches += 1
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
            except _SSEDeadlineError as err:
                last_err = f"TimeoutError: {err} (r_chars={err.reasoning_chars}, c_chars={err.content_chars})"
                pt, ct = _billable_tokens(err.usage, input_upper_bound, max_tokens)
                self.budget.settle(reservation, prompt_tokens=pt, completion_tokens=ct)
                self.last_call_timed_out = True
                break
            except TimeoutError as err:
                last_err = f"{type(err).__name__}: {err}"
                self.last_call_timed_out = True
                break
            except (OSError, ValueError, http.client.HTTPException) as err:
                last_err = f"{type(err).__name__}: {err}"
                reason = err.reason if isinstance(err, urllib.error.URLError) else err
                if isinstance(reason, TimeoutError):
                    self.last_call_timed_out = True
                    break
                if isinstance(reason, (ConnectionRefusedError, socket.gaierror)):
                    self.budget.release(reservation)
            finally:
                # After dispatch the gateway may have generated tokens even if reading
                # or decoding failed. A settlement or rejection above closes the handle.
                self.budget.settle(reservation, prompt_tokens=input_upper_bound)

            if retry_count < retries:
                backoff = min(10.0, 2.0 * (2**retry_count))
                remaining_cny = self.budget.scenario_remaining_cny(
                    scenario_name, scenario_budget_cny, remaining_scenarios=remaining_scenarios,
                )
                if (not enough_average_time(backoff) or remaining_window() - backoff < minimum_seconds
                        or remaining_cny < reservation.cost_cny):
                    break
                logger.info("Retrying LLM call (%d/%d) after %s", retry_count + 1, self.max_retries, last_err)
                time.sleep(backoff)
            retry_count += 1

        if last_err.startswith(("HTTP 5", "HTTP 429", "URLError", "OSError")):
            self._mark_provider_cooling(model)
        logger.warning("LLM call failed after retries (model=%s, err=%s)", model, last_err)
        return None


def _usage_count(usage: dict[str, Any], key: str, fallback: int) -> int:
    value = usage.get(key)
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        return int(value)
    return fallback


def _billable_tokens(usage: Any, input_bound: int, output_bound: int) -> tuple[int, int]:
    usage = usage if isinstance(usage, dict) else {}
    prompt = _usage_count(usage, "prompt_tokens", input_bound)
    completion = _usage_count(usage, "completion_tokens", output_bound)
    details = usage.get("completion_tokens_details")
    if isinstance(details, dict):
        completion = max(completion, _usage_count(details, "reasoning_tokens", 0))
    return prompt, completion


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
        if not isinstance(chunk, dict):
            continue
        if isinstance(chunk.get("usage"), dict) and chunk["usage"]:
            usage = chunk["usage"]
        text, r_len = _extract_delta_pieces(chunk)
        if text:
            parts.append(text)
        reasoning_chars += r_len
    return "".join(parts), reasoning_chars, usage


def _read_sse_stream(
    resp: Any,
    *,
    deadline: float,
    content_grace_seconds: float = 25.0,
) -> tuple[str, int, dict[str, Any]]:
    parts: list[str] = []
    reasoning_chars = 0
    content_chars = 0
    usage: dict[str, Any] = {}
    try:
        for raw_line in resp:
            effective_deadline = deadline + content_grace_seconds if content_chars > 0 else deadline
            if time.monotonic() > effective_deadline:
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
            if not isinstance(chunk, dict):
                continue
            if isinstance(chunk.get("usage"), dict) and chunk["usage"]:
                usage = chunk["usage"]
            text, r_len = _extract_delta_pieces(chunk)
            if text:
                parts.append(text)
                content_chars += len(text)
            reasoning_chars += r_len
    except TimeoutError as err:
        raise _SSEDeadlineError(str(err), reasoning_chars=reasoning_chars,
                                content_chars=content_chars, usage=usage) from err
    return "".join(parts), reasoning_chars, usage


def strip_thinking_tags(text: str) -> str:
    cleaned = _THINK_BLOCK_RE.sub("", text)
    if "<think>" in cleaned.lower():
        cleaned = _THINK_UNCLOSED_RE.sub("", cleaned)
    return cleaned.strip()


def _try_parse_json_dict(raw: str) -> dict[str, Any] | None:
    if not raw:
        return None
    for candidate in (raw, _TRAILING_COMMA_RE.sub(r"\1", raw)):
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue
    return None


def extract_json_object(text: str) -> dict[str, Any] | None:
    if not text:
        return None
    stripped = strip_thinking_tags(text)
    if not stripped:
        return None
    direct = _try_parse_json_dict(stripped)
    if direct is not None:
        return direct

    # Prose and fences may surround a decision. Only consider whole outer
    # objects: an inner object or an earlier draft cannot complete a cut-off reply.
    preferred = last_object = None
    start = depth = 0
    quoted = escaped = False
    for pos, char in enumerate(stripped):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif depth and char == '"':
            quoted = True
        elif char in "{[":
            if not depth:
                start = pos
            depth += 1
        elif depth and char in "}]":
            depth -= 1
            if not depth and stripped[start] == "{":
                obj = _try_parse_json_dict(stripped[start:pos + 1])
                if obj is not None:
                    last_object = obj
                    if _EXPECTED_JSON_KEYS.intersection(obj):
                        preferred = obj
    if depth:
        return None
    return preferred if preferred is not None else last_object
