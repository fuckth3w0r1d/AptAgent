from __future__ import annotations

import http.client
import json
import math
import random
import re
import threading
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
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")
_INVALID_JSON_ESCAPE_RE = re.compile(r'\\(?!["\\/bfnrtu])')
_EXPECTED_JSON_KEYS = frozenset(
    {
        "action",
        "calls",
        "verdict",
        "selected_clusters",
        "confirmed_clusters",
        "tactics",
        "draft_tactics",
        "objections",
        "confirmed_physical_ids",
        "ta_physical_ids",
        "exclude_group_ids",
    }
)
_UNSUPPORTED_MODEL_RE = re.compile(
    r"model.*(?:not\s+found|does\s+not\s+exist|unsupported|not\s+supported|unavailable|invalid)"
    r"|(?:supported\s+api\s+model\s+names|unknown\s+model|model_not_found|model_not_in_group|不提供模型)",
    re.IGNORECASE,
)
_CONCURRENT_LIMIT_RE = re.compile(r"limit\s+of\s+(\d+)\s+concurrent", re.IGNORECASE)


def _model_provider_group(model_name: str) -> str:
    return model_name.strip().lower().rsplit("/", 1)[-1]


class _PreservePostRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        if code in {301, 302, 307, 308} and req.get_method() == "POST":
            new_headers = {
                k: v
                for k, v in req.header_items()
                if k.lower() not in {"content-length", "host"}
            }
            return urllib.request.Request(
                newurl,
                data=req.data,
                headers=new_headers,
                origin_req_host=req.origin_req_host,
                unverifiable=True,
                method="POST",
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


urllib.request.install_opener(urllib.request.build_opener(_PreservePostRedirectHandler()))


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


@dataclass(slots=True)
class CallOutcome:
    response: LLMResponse | None
    timed_out: bool = False
    error: str = ""
    charged_cny: float = 0.0


class _SSEDeadlineError(TimeoutError):
    def __init__(self, message: str, *, reasoning_chars: int = 0, content_chars: int = 0) -> None:
        super().__init__(message)
        self.reasoning_chars = reasoning_chars
        self.content_chars = content_chars


class OpenAICompatClient:
    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        budget: BudgetTracker,
        timeout_seconds: float = 120.0,
        high_effort_timeout_seconds: float = 210.0,
        max_retries: int = 2,
        max_inflight_requests: int = 4,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key
        self.budget = budget
        self.timeout_seconds = float(timeout_seconds)
        self.high_effort_timeout_seconds = max(self.timeout_seconds, float(high_effort_timeout_seconds))
        self.max_retries = max(0, int(max_retries))
        self._state_lock = threading.Lock()
        self._inflight_cond = threading.Condition()
        self._max_inflight = max(1, int(max_inflight_requests))
        self._inflight_count = 0
        self.unavailable_models: set[str] = set()
        self._model_succeeded: set[str] = set()
        self._channel_fail_counts: dict[str, int] = {}
        self._provider_cooldown_until: dict[str, float] = {}
        self._model_timeout_streak: dict[str, int] = {}
        self._no_stream_options_models: set[str] = set()
        self._no_stream_models: set[str] = set()

    def _acquire_inflight_slot(self, timeout: float) -> bool:
        end = time.monotonic() + max(0.0, timeout)
        with self._inflight_cond:
            while self._inflight_count >= self._max_inflight:
                rem = end - time.monotonic()
                if rem <= 0.0:
                    return False
                self._inflight_cond.wait(timeout=rem)
            self._inflight_count += 1
            return True

    def _release_inflight_slot(self) -> None:
        with self._inflight_cond:
            self._inflight_count = max(0, self._inflight_count - 1)
            self._inflight_cond.notify()

    def _shrink_inflight_limit(self, detail: str) -> None:
        m = _CONCURRENT_LIMIT_RE.search(detail)
        parsed_limit = int(m.group(1)) if m else 0
        with self._inflight_cond:
            prev = self._max_inflight
            new_lim = max(1, min(prev, parsed_limit)) if parsed_limit >= 1 else max(2, prev // 2)
            if new_lim < prev:
                self._max_inflight = new_lim
                logger.info("Adaptive LLM concurrency reduced: %d -> %d", prev, new_lim)

    def is_model_unavailable(self, model_name: str) -> bool:
        key = model_name.strip().lower()
        with self._state_lock:
            return key in self.unavailable_models

    def mark_model_unavailable(self, model_name: str) -> None:
        key = model_name.strip().lower()
        with self._state_lock:
            self.unavailable_models.add(key)

    def is_provider_cooling(self, model_name: str) -> bool:
        grp = _model_provider_group(model_name)
        with self._state_lock:
            until = self._provider_cooldown_until.get(grp, 0.0)
        return time.monotonic() < until

    def _mark_provider_cooling(self, model_name: str, seconds: float = 20.0) -> None:
        grp = _model_provider_group(model_name)
        with self._state_lock:
            self._provider_cooldown_until[grp] = time.monotonic() + seconds

    def _record_timeout_for_cooling(self, model_name: str, *, sse_empty_guard: bool = False) -> None:
        grp = _model_provider_group(model_name)
        with self._state_lock:
            streak = self._model_timeout_streak.get(grp, 0) + 1
            self._model_timeout_streak[grp] = streak
            if streak >= 2 or (sse_empty_guard and "glm-5.3-flash" in grp):
                cooldown_s = min(90.0, 25.0 * streak)
                self._provider_cooldown_until[grp] = time.monotonic() + cooldown_s

    def _reset_timeout_streak(self, model_name: str) -> None:
        grp = _model_provider_group(model_name)
        with self._state_lock:
            if grp in self._model_timeout_streak:
                self._model_timeout_streak[grp] = 0

    def _model_stream_flags(self, model_key: str) -> tuple[bool, bool]:
        with self._state_lock:
            use_stream = model_key not in self._no_stream_models
            use_stream_opts = use_stream and model_key not in self._no_stream_options_models
            return use_stream, use_stream_opts

    def _disable_stream_options(self, model_key: str) -> None:
        with self._state_lock:
            self._no_stream_options_models.add(model_key)

    def _disable_stream_for_model(self, model_key: str) -> None:
        with self._state_lock:
            self._no_stream_models.add(model_key)
            self._no_stream_options_models.add(model_key)

    def _endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return f"{self.base_url}/chat/completions"

    def chat_completion_outcome(
        self,
        *,
        model: str,
        messages: list[dict[str, str]],
        reasoning_effort: str = "low",
        max_tokens: int = 2400,
        temperature: float | None = 0.0,
        scenario_budget_remaining_cny: float | None = None,
        max_wait_seconds: float | None = None,
        deadline: float | None = None,
        scenario_name: str = "",
    ) -> CallOutcome:
        model_key = model.strip().lower()
        if self.is_model_unavailable(model_key):
            return CallOutcome(response=None, timed_out=False, error="model_unavailable")
        safe_effort = safe_reasoning_effort(model, reasoning_effort)

        char_len = sum(len(str(m.get("content", ""))) for m in messages)
        utf8_bytes = sum(len(str(m.get("content", "")).encode("utf-8")) for m in messages)
        bytes_per_tok = 3.4 if char_len > 0 and utf8_bytes <= char_len * 1.15 else 2.6
        approx_in_tokens = max(100, math.ceil(utf8_bytes / bytes_per_tok) + 64)
        if safe_effort in {"high", "max"}:
            expected_out_tokens = max_tokens
        elif safe_effort == "medium":
            expected_out_tokens = min(max_tokens, 3600)
        elif safe_effort == "none":
            expected_out_tokens = min(max_tokens, 1200)
        else:
            expected_out_tokens = min(max_tokens, 2400)
        est_cost = estimate_cost_cny(model, approx_in_tokens, expected_out_tokens)

        if scenario_budget_remaining_cny is not None and est_cost > scenario_budget_remaining_cny:
            logger.warning(
                "Skipping LLM call: estimated cost %.4f CNY exceeds scenario budget %.4f CNY",
                est_cost,
                scenario_budget_remaining_cny,
            )
            return CallOutcome(response=None, timed_out=False, error="scenario_budget_exhausted")

        reserved = self.budget.reserve(est_cost)
        if reserved is None:
            logger.warning(
                "Skipping LLM call: global budget/time exhausted (spent=%.4f reserved=%.4f CNY, rem_s=%.1f)",
                self.budget.spent_cny,
                self.budget.reserved_cny,
                self.budget.remaining_seconds,
            )
            return CallOutcome(response=None, timed_out=False, error="global_budget_exhausted")

        hard_ceiling = self.budget.deadline_monotonic - 5.0
        if deadline is not None:
            hard_ceiling = min(hard_ceiling, float(deadline))
        call_deadline = hard_ceiling
        if max_wait_seconds is not None:
            call_deadline = min(call_deadline, time.monotonic() + max(0.0, float(max_wait_seconds)))

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_key}",
        }

        last_err = ""
        use_stream, use_stream_opts = self._model_stream_flags(model_key)
        include_effort = True
        cur_effort = safe_effort
        retry_count = 0
        compat_switches = 0
        settled = False

        try:
            while retry_count <= self.max_retries and compat_switches <= 3:
                pre_rem = min(call_deadline, self.budget.deadline_monotonic - 5.0) - time.monotonic()
                if pre_rem <= 5.0:
                    logger.warning("Skipping LLM call: insufficient remaining time (%.1fs).", pre_rem)
                    return CallOutcome(response=None, timed_out=False, error="insufficient_time")

                req_payload: dict[str, Any] = {
                    "model": model,
                    "messages": messages,
                    "max_tokens": max_tokens,
                }
                if include_effort:
                    req_payload["reasoning_effort"] = cur_effort
                if temperature is not None and cur_effort == "none":
                    req_payload["temperature"] = temperature
                if use_stream:
                    req_payload["stream"] = True
                    if use_stream_opts:
                        req_payload["stream_options"] = {"include_usage": True}
                body_bytes = json.dumps(req_payload, ensure_ascii=False).encode("utf-8")

                request = urllib.request.Request(
                    self._endpoint(),
                    data=body_bytes,
                    headers=headers,
                    method="POST",
                )

                sem_wait = max(1.0, pre_rem - 5.0)
                if not self._acquire_inflight_slot(sem_wait):
                    logger.warning("Skipping LLM call: inflight slot wait exceeded %.1fs.", sem_wait)
                    return CallOutcome(response=None, timed_out=False, error="semaphore_timeout")

                try:
                    effective_ceiling = min(hard_ceiling, self.budget.deadline_monotonic - 5.0)
                    effective_call_deadline = min(call_deadline, effective_ceiling)
                    remaining_after_queue = effective_call_deadline - time.monotonic()
                    base_timeout = (
                        self.high_effort_timeout_seconds
                        if cur_effort in {"high", "max"}
                        else self.timeout_seconds
                    )
                    req_timeout = min(base_timeout, remaining_after_queue)
                    if req_timeout <= 5.0:
                        logger.warning(
                            "Skipping LLM call after queue wait: insufficient remaining time (%.1fs).",
                            req_timeout,
                        )
                        return CallOutcome(response=None, timed_out=False, error="insufficient_time")

                    if use_stream:
                        sock_cap = 165.0 if cur_effort in {"high", "max"} else (110.0 if cur_effort == "medium" else 75.0)
                        sock_timeout = min(sock_cap, req_timeout)
                    else:
                        sock_timeout = req_timeout
                    req_start = time.monotonic()
                    req_deadline = min(effective_call_deadline, req_start + req_timeout)
                    content_grace = min(15.0, max(0.0, effective_ceiling - req_deadline))
                    if cur_effort == "none":
                        empty_reason_cap = None
                    elif cur_effort == "low" and "glm-5.3-flash" in model_key:
                        empty_reason_cap = 10000
                    elif cur_effort == "low":
                        empty_reason_cap = max(12000, min(24000, int(max_tokens * 4.0)))
                    else:
                        empty_reason_cap = max(24000, int(max_tokens * 5.2))

                    with urllib.request.urlopen(request, timeout=sock_timeout) as resp:
                        ctype = ""
                        if hasattr(resp, "headers") and resp.headers is not None:
                            ctype = str(resp.headers.get("Content-Type") or "").lower()
                        reasoning_chars = 0
                        if use_stream and "text/event-stream" in ctype:
                            content, reasoning_chars, usage = _read_sse_stream(
                                resp,
                                deadline=req_deadline,
                                content_grace_seconds=content_grace,
                                max_empty_reasoning_chars=empty_reason_cap,
                                empty_deadline_reserve_seconds=4.0,
                            )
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
                        effort=cur_effort,
                    )
                    latency_s = time.monotonic() - req_start
                    cost_cny = self.budget.settle(
                        reserved,
                        model,
                        prompt_tokens,
                        completion_tokens,
                        scenario_name=scenario_name,
                    )
                    settled = True
                    with self._state_lock:
                        self._model_succeeded.add(model_key)
                        self._channel_fail_counts.pop(model_key, None)
                    self._reset_timeout_streak(model)
                    logger.info(
                        "LLM ok: model=%s effort=%s pt=%d ct=%d r_chars=%d c_chars=%d dt=%.1fs cost=%.4f",
                        model,
                        cur_effort,
                        prompt_tokens,
                        completion_tokens,
                        reasoning_chars,
                        len(content),
                        latency_s,
                        cost_cny,
                    )
                    llm_resp = LLMResponse(
                        content=content,
                        model=model,
                        reasoning_effort=cur_effort,
                        prompt_tokens=prompt_tokens,
                        completion_tokens=completion_tokens,
                        cost_cny=cost_cny,
                        raw_json=extract_json_object(content),
                        reasoning_chars=reasoning_chars,
                        latency_seconds=round(latency_s, 2),
                    )
                    return CallOutcome(response=llm_resp, timed_out=False, charged_cny=cost_cny)
                except urllib.error.HTTPError as err:
                    status = err.code
                    detail = ""
                    try:
                        detail = err.read(240).decode("utf-8", errors="replace").replace("\n", " ").strip()
                    except Exception:
                        detail = ""
                    last_err = f"HTTP {status}" + (f" ({detail})" if detail else "")
                    detail_low = detail.lower()
                    if use_stream and status in (400, 422) and ("stream" in detail_low or "include_usage" in detail_low):
                        if use_stream_opts:
                            use_stream_opts = False
                            self._disable_stream_options(model_key)
                        else:
                            use_stream = False
                            self._disable_stream_for_model(model_key)
                        compat_switches += 1
                        continue
                    if include_effort and status in (400, 422) and not _is_unsupported_model_error(status, detail):
                        if "reasoning_effort" in detail_low or "reasoning" in detail_low:
                            if cur_effort in {"medium", "high", "max"}:
                                cur_effort = "low"
                            else:
                                include_effort = False
                            compat_switches += 1
                            continue
                        if cur_effort in {"medium", "high", "max"}:
                            cur_effort = "low"
                            compat_switches += 1
                            continue
                    if status in (402, 422, 429) and (
                        "budget_exceeded" in detail_low
                        or "budget has been exceeded" in detail_low
                        or "insufficient_quota" in detail_low
                    ):
                        self.budget.mark_remote_budget_exhausted()
                        logger.warning(
                            "Remote API budget exhausted (%s); fusing remaining LLM calls.",
                            last_err,
                        )
                        return CallOutcome(response=None, timed_out=False, error=last_err)
                    if status == 429 and "concurrent" in detail_low:
                        self._shrink_inflight_limit(detail)
                    if status >= 500 and (
                        "get_channel_failed" in detail_low
                        or "可用渠道不存在" in detail_low
                        or "no available channel" in detail_low
                    ):
                        with self._state_lock:
                            ever_ok = model_key in self._model_succeeded
                            cnt = self._channel_fail_counts.get(model_key, 0) + 1
                            self._channel_fail_counts[model_key] = cnt
                        if not ever_ok and cnt >= 2:
                            self.mark_model_unavailable(model_key)
                            logger.warning(
                                "Marking model=%s unavailable for remainder of run (%s)",
                                model,
                                last_err,
                            )
                            return CallOutcome(response=None, timed_out=False, error=last_err)
                        if ever_ok:
                            self._mark_provider_cooling(model, seconds=8.0)
                    if 400 <= status < 500 and status != 429:
                        if _is_unsupported_model_error(status, detail):
                            self.mark_model_unavailable(model_key)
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
                                cur_effort,
                            )
                        return CallOutcome(response=None, timed_out=False, error=last_err)
                except _SSEDeadlineError as err:
                    last_err = f"TimeoutError: {err} (r_chars={err.reasoning_chars}, c_chars={err.content_chars})"
                    obs_tokens = (err.reasoning_chars + err.content_chars) // 3
                    charged_out = max(400, obs_tokens) if obs_tokens > 0 else expected_out_tokens
                    charged = self.budget.settle(
                        reserved,
                        model,
                        approx_in_tokens,
                        charged_out,
                        scenario_name=scenario_name,
                    )
                    settled = True
                    self._record_timeout_for_cooling(model, sse_empty_guard=(err.content_chars == 0))
                    logger.warning("LLM call timed out (model=%s, err=%s)", model, last_err)
                    return CallOutcome(response=None, timed_out=True, error=last_err, charged_cny=charged)
                except TimeoutError as err:
                    last_err = f"{type(err).__name__}: {err}"
                    charged = self.budget.settle(
                        reserved,
                        model,
                        approx_in_tokens,
                        expected_out_tokens,
                        scenario_name=scenario_name,
                    )
                    settled = True
                    self._record_timeout_for_cooling(model)
                    logger.warning("LLM call timed out (model=%s, err=%s)", model, last_err)
                    return CallOutcome(response=None, timed_out=True, error=last_err, charged_cny=charged)
                except (urllib.error.URLError, json.JSONDecodeError, OSError, http.client.HTTPException) as err:
                    last_err = f"{type(err).__name__}: {err}"
                    if isinstance(err, urllib.error.URLError) and isinstance(err.reason, TimeoutError):
                        charged = self.budget.settle(
                            reserved,
                            model,
                            approx_in_tokens,
                            expected_out_tokens,
                            scenario_name=scenario_name,
                        )
                        settled = True
                        self._record_timeout_for_cooling(model)
                        logger.warning("LLM call timed out (model=%s, err=%s)", model, last_err)
                        return CallOutcome(response=None, timed_out=True, error=last_err, charged_cny=charged)
                finally:
                    self._release_inflight_slot()

                if retry_count < self.max_retries:
                    if self.budget.is_hard_fused():
                        logger.warning("Aborting LLM retry: global hard fuse reached.")
                        break
                    backoff = min(12.0, 1.8 * (2**retry_count) + random.uniform(0.2, 1.1))
                    rem_before_sleep = min(call_deadline, self.budget.deadline_monotonic - 5.0) - time.monotonic()
                    if rem_before_sleep <= backoff + 6.0:
                        logger.warning("Aborting LLM retry: insufficient remaining time (%.1fs).", rem_before_sleep)
                        break
                    logger.info("Retrying LLM call (%d/%d) after %s", retry_count + 1, self.max_retries, last_err)
                    time.sleep(backoff)
                retry_count += 1

            if last_err.startswith(("HTTP 5", "HTTP 429", "URLError", "OSError", "IncompleteRead", "RemoteDisconnected")):
                self._mark_provider_cooling(model)
            logger.warning("LLM call failed after retries (model=%s, err=%s)", model, last_err)
            return CallOutcome(response=None, timed_out=False, error=last_err)
        finally:
            if not settled:
                self.budget.release(reserved)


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


def _read_sse_stream(
    resp: Any,
    *,
    deadline: float,
    content_grace_seconds: float = 30.0,
    max_empty_reasoning_chars: int | None = None,
    empty_deadline_reserve_seconds: float = 0.0,
) -> tuple[str, int, dict[str, Any]]:
    parts: list[str] = []
    reasoning_chars = 0
    content_chars = 0
    usage: dict[str, Any] = {}
    for raw_line in resp:
        now = time.monotonic()
        effective_deadline = deadline + content_grace_seconds if content_chars > 0 else deadline
        if now > effective_deadline:
            raise _SSEDeadlineError(
                "SSE stream exceeded request deadline",
                reasoning_chars=reasoning_chars,
                content_chars=content_chars,
            )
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
            content_chars += len(text)
        reasoning_chars += r_len
        if content_chars == 0:
            if max_empty_reasoning_chars is not None and reasoning_chars >= max_empty_reasoning_chars:
                raise _SSEDeadlineError(
                    "SSE stream exceeded empty reasoning cap",
                    reasoning_chars=reasoning_chars,
                    content_chars=content_chars,
                )
            if (
                empty_deadline_reserve_seconds > 0.0
                and reasoning_chars >= 6000
                and (deadline - time.monotonic()) < empty_deadline_reserve_seconds
            ):
                raise _SSEDeadlineError(
                    "SSE stream reached empty-content deadline guard",
                    reasoning_chars=reasoning_chars,
                    content_chars=content_chars,
                )
    return "".join(parts), reasoning_chars, usage


def strip_thinking_tags(text: str) -> str:
    cleaned = _THINK_BLOCK_RE.sub("", text)
    if "<think>" in cleaned.lower():
        cleaned = _THINK_UNCLOSED_RE.sub("", cleaned)
    return cleaned.strip()


def _try_parse_json_dict(raw: str) -> dict[str, Any] | None:
    if not raw:
        return None
    escaped = _INVALID_JSON_ESCAPE_RE.sub(r"\\\\", raw)
    candidates = (
        raw,
        _TRAILING_COMMA_RE.sub(r"\1", raw),
        escaped,
        _TRAILING_COMMA_RE.sub(r"\1", escaped),
    )
    for candidate in candidates:
        try:
            parsed = json.loads(candidate, strict=False)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue
    return None


def _scan_balanced_json_dicts(text: str) -> list[dict[str, Any]]:
    decoder = json.JSONDecoder(strict=False)
    found: list[dict[str, Any]] = []
    pos = 0
    length = len(text)
    while pos < length:
        idx = text.find("{", pos)
        if idx == -1:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
            if isinstance(obj, dict):
                found.append(obj)
                pos = end
                continue
        except json.JSONDecodeError:
            pass
        pos = idx + 1
    return found


def _has_expected_json_key(obj: dict[str, Any]) -> bool:
    return any(k in obj for k in _EXPECTED_JSON_KEYS)


def extract_json_object(text: str) -> dict[str, Any] | None:
    if not text:
        return None
    stripped = strip_thinking_tags(text)
    if not stripped:
        return None
    direct = _try_parse_json_dict(stripped)
    if direct is not None and _has_expected_json_key(direct):
        return direct

    for match in _JSON_BLOCK_RE.finditer(stripped):
        parsed = _try_parse_json_dict(match.group(1))
        if parsed is not None and _has_expected_json_key(parsed):
            return parsed

    for candidate_text in (stripped, _TRAILING_COMMA_RE.sub(r"\1", stripped)):
        dicts = _scan_balanced_json_dicts(candidate_text)
        if dicts:
            for obj in reversed(dicts):
                if _has_expected_json_key(obj):
                    return obj

    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end > start:
        sliced = _try_parse_json_dict(stripped[start : end + 1])
        if sliced is not None and _has_expected_json_key(sliced):
            return sliced
    return None
