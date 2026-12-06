from __future__ import annotations

import contextlib
import http.client
import json
import logging
import random
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from submission_agent.llm.budget import BUDGET_EPSILON_CNY, BudgetTracker
from submission_agent.llm.catalog import estimate_request_cost_cny, get_model_spec, safe_reasoning_effort
from submission_agent.utils.logging_utils import get_logger

logger = get_logger("aptagent.llm")

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", flags=re.DOTALL | re.IGNORECASE)
_THINK_UNCLOSED_RE = re.compile(r"<think>.*$", flags=re.DOTALL | re.IGNORECASE)
_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", flags=re.DOTALL | re.IGNORECASE)
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")
_JSON_ESCAPE_TOKEN_RE = re.compile(r'\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})|\\')
_JSON_NUM_RE = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?(?=$|[\s,}\]])")
_JSON_LITERAL_RE = re.compile(r"(?:true|false|null)(?=$|[\s,}\]])")
_EXPECTED_JSON_KEYS = frozenset(
    {
        "action",
        "calls",
        "verdict",
        "risk_level",
        "suspect_benign_clusters",
        "selected_clusters",
        "confirmed_clusters",
        "tactics",
        "objections",
        "confirmed_physical_ids",
        "ta_physical_ids",
        "exclude_event_aliases",
    }
)
_UNSUPPORTED_MODEL_RE = re.compile(
    r"model.*(?:not\s+found|does\s+not\s+exist|unsupported|not\s+supported|unavailable|invalid)"
    r"|(?:supported\s+api\s+model\s+names|unknown\s+model|model_not_found|model_not_in_group|不提供模型)",
    re.IGNORECASE,
)
_CONCURRENT_LIMIT_RE = re.compile(r"limit\s+of\s+(\d+)\s+concurrent", re.IGNORECASE)
_RATE_LIMIT_RE = re.compile(
    r"concurren|rate[\s_-]*limit|too[\s_-]+many[\s_-]+requests|(?:requests|tokens) per (?:second|minute)|\b(?:rpm|tpm)\b",
    re.IGNORECASE,
)


def _http_origin(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urllib.parse.urlsplit(url)
        default_port = {"http": 80, "https": 443}.get(parts.scheme)
        host = parts.hostname
        if default_port is None or not host:
            return None
        port = parts.port
        return parts.scheme, host.lower(), default_port if port is None else port
    except ValueError:
        return None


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
        origin = _http_origin(req.full_url)
        if origin is None or origin != _http_origin(newurl):
            raise urllib.error.HTTPError(newurl, code, "Blocked cross-origin redirect with credentials", headers, fp)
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


@dataclass(slots=True)
class _ResponseProgress:
    content_chars: int = 0
    reasoning_chars: int = 0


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
        self._initial_max_inflight = self._max_inflight
        self._inflight_success_streak = 0
        self._inflight_count = 0
        self.unavailable_models: set[str] = set()
        self._model_succeeded: set[str] = set()
        self._channel_fail_counts: dict[str, int] = {}
        self._provider_cooldown_until: dict[str, float] = {}
        self._model_timeout_streak: dict[str, int] = {}
        self._no_stream_options_models: set[str] = set()
        self._no_stream_models: set[str] = set()
        self._unsupported_efforts: dict[str, set[str]] = {}
        self._no_effort_models: set[str] = set()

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
            self._inflight_success_streak = 0
            prev = self._max_inflight
            new_lim = max(1, min(prev, parsed_limit)) if parsed_limit >= 1 else max(2, prev // 2)
            if new_lim < prev:
                self._max_inflight = new_lim
                logger.info("Adaptive LLM concurrency reduced: %d -> %d", prev, new_lim)

    def _record_inflight_success(self) -> None:
        with self._inflight_cond:
            self._inflight_success_streak += 1
            if self._inflight_success_streak >= 4:
                self._inflight_success_streak = 0
                if self._max_inflight < self._initial_max_inflight:
                    prev = self._max_inflight
                    self._max_inflight += 1
                    logger.info("Adaptive LLM concurrency recovered: %d -> %d", prev, self._max_inflight)
                    self._inflight_cond.notify()

    def is_model_unavailable(self, model_name: str) -> bool:
        key = model_name.strip().lower()
        with self._state_lock:
            return key in self.unavailable_models

    def mark_model_unavailable(self, model_name: str) -> None:
        key = model_name.strip().lower()
        with self._state_lock:
            self.unavailable_models.add(key)

    def is_provider_cooling(self, model_name: str) -> bool:
        key = model_name.strip().lower()
        with self._state_lock:
            until = self._provider_cooldown_until.get(key, 0.0)
        return time.monotonic() < until

    def _mark_provider_cooling(self, model_name: str, seconds: float = 20.0) -> None:
        key = model_name.strip().lower()
        until = time.monotonic() + seconds
        with self._state_lock:
            if until > self._provider_cooldown_until.get(key, 0.0):
                self._provider_cooldown_until[key] = until

    def _record_unsupported_effort(self, model_key: str, effort: str) -> None:
        with self._state_lock:
            self._unsupported_efforts.setdefault(model_key, set()).add(effort)

    def _mark_no_effort_model(self, model_key: str) -> None:
        with self._state_lock:
            self._no_effort_models.add(model_key)

    def _request_effort(self, model_name: str, desired: str) -> tuple[str, bool]:
        key = model_name.strip().lower()
        effort = safe_reasoning_effort(model_name, desired)
        with self._state_lock:
            omit = key in self._no_effort_models
            unsupported = self._unsupported_efforts.get(key, ())
            if not omit and effort in unsupported:
                if effort != "low" and "low" not in unsupported:
                    return "low", True
                omit = True
        return (get_model_spec(model_name).default_effort, False) if omit else (effort, True)

    def effective_reasoning_effort(self, model_name: str, desired: str) -> str:
        """Resolve the effort that can be sent with the provider capabilities seen so far."""
        return self._request_effort(model_name, desired)[0]

    def _record_timeout_for_cooling(self, model_name: str) -> None:
        key = model_name.strip().lower()
        with self._state_lock:
            streak = self._model_timeout_streak.get(key, 0) + 1
            if streak >= 2:
                self._provider_cooldown_until[key] = max(
                    self._provider_cooldown_until.get(key, 0.0), time.monotonic() + 20.0,
                )
                self._model_timeout_streak.pop(key, None)
            else:
                self._model_timeout_streak[key] = streak

    def _reset_timeout_streak(self, model_name: str) -> None:
        key = model_name.strip().lower()
        with self._state_lock:
            self._model_timeout_streak.pop(key, None)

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
        role: str = "",
    ) -> CallOutcome:
        model_key = model.strip().lower()
        role_tag = (role or "unknown").strip() or "unknown"
        scenario_tag = scenario_name or "-"
        if scenario_name and (scenario_name == "-" or scenario_name.startswith('"') or any(c.isspace() for c in scenario_name)):
            scenario_tag = json.dumps(scenario_name)
        started_s = self.budget.elapsed_seconds
        cur_effort, include_effort = self._request_effort(model, reasoning_effort)
        approx_in_tokens = 0

        def log_outcome(
            status: str,
            *,
            prompt_tokens: int = 0,
            completion_tokens: int = 0,
            reasoning_chars: int = 0,
            content_chars: int = 0,
            latency_s: float = 0.0,
            cost_cny: float = 0.0,
            error: str = "",
        ) -> None:
            logger.log(
                logging.INFO if status == "ok" else logging.WARNING,
                "LLM %s: scen=%s role=%s model=%s effort=%s requested_effort=%s max_tokens=%d est_pt=%d "
                "pt=%d ct=%d r_chars=%d c_chars=%d dt=%.3fs cost=%.9f start=%.3f end=%.3f err=%s",
                status, scenario_tag, role_tag, model, cur_effort, reasoning_effort or "-", max_tokens, approx_in_tokens,
                prompt_tokens, completion_tokens, reasoning_chars, content_chars, latency_s, cost_cny,
                started_s, self.budget.elapsed_seconds, " ".join(error.splitlines()) or "-",
            )

        def skipped(reason: str, detail: str = "") -> CallOutcome:
            log_outcome("skip", error=f"{reason} ({detail})" if detail else reason)
            return CallOutcome(response=None, error=reason)

        def failed(error: str) -> CallOutcome:
            log_outcome("error", error=error)
            return CallOutcome(response=None, error=error)

        if self.is_model_unavailable(model_key):
            return skipped("model_unavailable")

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
        should_cool_provider = False
        use_stream, use_stream_opts = self._model_stream_flags(model_key)
        retry_count = 0
        compat_switches = 0
        reserved: float | None = None
        priced_effort = ""
        settled = False

        try:
            while retry_count <= self.max_retries and compat_switches <= 3:
                if priced_effort != cur_effort or reserved is None:
                    approx_in_tokens, expected_out_tokens, est_cost = estimate_request_cost_cny(
                        model, messages, reasoning_effort=cur_effort, max_tokens=max_tokens,
                    )
                    if (
                        scenario_budget_remaining_cny is not None
                        and est_cost > scenario_budget_remaining_cny + BUDGET_EPSILON_CNY
                    ):
                        return skipped("scenario_budget_exhausted", f"estimate={est_cost:.6f} allowance={scenario_budget_remaining_cny:.6f}")
                    new_reservation = self.budget.reserve(
                        est_cost, scenario_name=scenario_name, replacing_cny=reserved or 0.0,
                    )
                    if new_reservation is None:
                        return skipped("global_budget_exhausted", f"estimate={est_cost:.6f} remaining={self.budget.remaining_cny:.6f}")
                    reserved = new_reservation
                    priced_effort = cur_effort
                pre_rem = min(call_deadline, self.budget.deadline_monotonic - 5.0) - time.monotonic()
                if pre_rem <= 5.0:
                    return skipped("insufficient_time", f"remaining={pre_rem:.1f}s")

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
                    return skipped("semaphore_timeout", f"wait_limit={sem_wait:.1f}s")

                req_start = time.monotonic()
                progress = _ResponseProgress()
                read_sse = False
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
                        return skipped("insufficient_time", f"after_queue={req_timeout:.1f}s")

                    if use_stream:
                        sock_cap = 165.0 if cur_effort in {"high", "max"} else (110.0 if cur_effort == "medium" else 75.0)
                        sock_timeout = min(sock_cap, req_timeout)
                    else:
                        sock_timeout = req_timeout
                    req_deadline = min(effective_call_deadline, req_start + req_timeout)
                    content_grace = min(15.0, max(0.0, effective_ceiling - req_deadline))
                    if cur_effort == "none":
                        empty_reason_cap = None
                    elif cur_effort == "low" and "glm-5.3-flash" in model_key:
                        empty_reason_cap = max(11000, min(14000, int(max_tokens * 2.5)))
                    elif cur_effort == "low":
                        empty_reason_cap = max(20000, int(max_tokens * 4.2))
                    elif cur_effort == "medium":
                        empty_reason_cap = max(16000, min(24000, int(max_tokens * 3.5)))
                    else:
                        empty_reason_cap = max(24000, min(36000, int(max_tokens * 4.0)))

                    with urllib.request.urlopen(request, timeout=sock_timeout) as resp:
                        ctype = ""
                        if hasattr(resp, "headers") and resp.headers is not None:
                            ctype = str(resp.headers.get("Content-Type") or "").lower()
                        reasoning_chars = 0
                        read_sse = use_stream and "text/event-stream" in ctype
                        if read_sse:
                            content, reasoning_chars, usage = _read_sse_stream(
                                resp,
                                deadline=req_deadline,
                                content_grace_seconds=content_grace,
                                max_empty_reasoning_chars=empty_reason_cap,
                                empty_deadline_reserve_seconds=4.0,
                                progress=progress,
                            )
                        else:
                            raw_text = _read_response_text(resp, deadline=req_deadline, progress=progress)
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
                    self._record_inflight_success()
                    log_outcome(
                        "ok", prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
                        reasoning_chars=reasoning_chars, content_chars=len(content), latency_s=latency_s, cost_cny=cost_cny,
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
                    self._reset_timeout_streak(model)
                    status = err.code
                    raw_detail = ""
                    try:
                        raw_detail = err.read(1024).decode("utf-8", errors="replace").replace("\n", " ").strip()
                    except Exception:
                        raw_detail = ""
                    detail = raw_detail[:240]
                    last_err = f"HTTP {status}" + (f" ({detail})" if detail else "")
                    detail_low = raw_detail.lower()
                    is_remote_budget_fuse = (
                        status in (402, 422)
                        and (
                            "budget_exceeded" in detail_low
                            or "budget has been exceeded" in detail_low
                            or "insufficient_quota" in detail_low
                            or "quota_exceeded" in detail_low
                            or "balance" in detail_low
                        )
                    ) or (
                        status == 429
                        and (
                            "budget_exceeded" in detail_low
                            or "budget has been exceeded" in detail_low
                        )
                    )
                    if is_remote_budget_fuse:
                        self.budget.mark_remote_budget_exhausted()
                        return failed(last_err)
                    if status == 429 and ("insufficient_quota" in detail_low or "quota_exceeded" in detail_low):
                        self._mark_provider_cooling(model, seconds=60.0)
                        return failed(last_err)
                    if use_stream and status in (400, 422) and ("stream" in detail_low or "include_usage" in detail_low):
                        if use_stream_opts:
                            use_stream_opts = False
                            self._disable_stream_options(model_key)
                        else:
                            use_stream = False
                            self._disable_stream_for_model(model_key)
                        compat_switches += 1
                        continue
                    if include_effort and status in (400, 422) and not _is_unsupported_model_error(status, raw_detail):
                        if "reasoning_effort" in detail_low or "reasoning" in detail_low:
                            self._record_unsupported_effort(model_key, cur_effort)
                            cur_effort, include_effort = self._request_effort(model, reasoning_effort)
                            if not include_effort:
                                self._mark_no_effort_model(model_key)
                            compat_switches += 1
                            continue
                        if status == 400 and cur_effort in {"medium", "high", "max"}:
                            self._record_unsupported_effort(model_key, cur_effort)
                            cur_effort = "low"
                            compat_switches += 1
                            continue
                    if status == 429 and _RATE_LIMIT_RE.search(raw_detail):
                        self._shrink_inflight_limit(raw_detail)
                    if status >= 500 or status == 429:
                        should_cool_provider = True
                    if status >= 500 and (
                        "get_channel_failed" in detail_low
                        or "可用渠道不存在" in detail_low
                        or "no available channel" in detail_low
                    ):
                        with self._state_lock:
                            ever_ok = model_key in self._model_succeeded
                            cnt = self._channel_fail_counts.get(model_key, 0) + 1
                            self._channel_fail_counts[model_key] = cnt
                        if cnt >= 2:
                            self._mark_provider_cooling(model, seconds=180.0)
                            return failed(last_err)
                        if ever_ok:
                            self._mark_provider_cooling(model, seconds=15.0)
                    if 400 <= status < 500 and status != 429:
                        if _is_unsupported_model_error(status, raw_detail):
                            self.mark_model_unavailable(model_key)
                        return failed(last_err)
                except (OSError, ValueError, http.client.HTTPException) as err:
                    last_err = f"{type(err).__name__}: {err}"
                    read_err = err.reason if isinstance(err, urllib.error.URLError) else err
                    timed_out = isinstance(read_err, TimeoutError)
                    incomplete = isinstance(read_err, http.client.IncompleteRead)
                    r_chars, c_chars = progress.reasoning_chars, progress.content_chars
                    if isinstance(read_err, _SSEDeadlineError):
                        r_chars, c_chars = read_err.reasoning_chars, read_err.content_chars
                        last_err = f"TimeoutError: {read_err} (r_chars={r_chars}, c_chars={c_chars})"
                    elif read_sse and incomplete and read_err.partial:
                        partial_content, partial_reasoning, _ = _parse_sse_text(read_err.partial.decode("utf-8", errors="replace"))
                        c_chars += len(partial_content)
                        r_chars += partial_reasoning
                    if timed_out or incomplete or r_chars or c_chars:
                        obs_tokens = (r_chars + c_chars) // 3
                        if timed_out:
                            charged_out = max(400, obs_tokens) if obs_tokens else expected_out_tokens
                            self._record_timeout_for_cooling(model)
                        else:
                            charged_out = max(1, obs_tokens)
                            self._reset_timeout_streak(model)
                            if isinstance(read_err, (OSError, http.client.HTTPException)):
                                self._mark_provider_cooling(model)
                        charged = self.budget.settle(
                            reserved, model, approx_in_tokens, charged_out, scenario_name=scenario_name,
                        )
                        settled = True
                        log_outcome(
                            "timeout" if timed_out else "error", prompt_tokens=approx_in_tokens, completion_tokens=charged_out,
                            reasoning_chars=r_chars, content_chars=c_chars, latency_s=time.monotonic() - req_start,
                            cost_cny=charged, error=last_err,
                        )
                        return CallOutcome(response=None, timed_out=timed_out, error=last_err, charged_cny=charged)
                    self._reset_timeout_streak(model)
                    if isinstance(err, (OSError, http.client.HTTPException)):
                        should_cool_provider = True
                finally:
                    self._release_inflight_slot()

                if retry_count < self.max_retries:
                    if self.budget.is_hard_fused():
                        break
                    backoff = min(12.0, 1.8 * (2**retry_count) + random.uniform(0.2, 1.1))
                    rem_before_sleep = min(call_deadline, self.budget.deadline_monotonic - 5.0) - time.monotonic()
                    if rem_before_sleep <= backoff + 6.0:
                        break
                    logger.info("LLM retry: scen=%s role=%s model=%s attempt=%d/%d", scenario_tag, role_tag, model, retry_count + 1, self.max_retries)
                    time.sleep(backoff)
                retry_count += 1

            if should_cool_provider:
                self._mark_provider_cooling(model)
            return failed(last_err)
        finally:
            if not settled and reserved is not None:
                self.budget.release(reserved, scenario_name=scenario_name)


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


def _set_stream_socket_timeout(resp: Any, timeout_s: float) -> None:
    sock = None
    fp = getattr(resp, "fp", None)
    raw = getattr(fp, "raw", None) if fp is not None else getattr(resp, "raw", None)
    if raw is not None:
        sock = getattr(raw, "_sock", None)
    if sock is None:
        sock = getattr(resp, "_sock", None)
    settimeout = getattr(sock, "settimeout", None)
    if callable(settimeout):
        with contextlib.suppress(AttributeError, OSError, TypeError, ValueError):
            settimeout(max(0.001, float(timeout_s)))


def _read_response_text(resp: Any, *, deadline: float, progress: _ResponseProgress) -> str:
    # HTTPResponse.read1 returns after at most one underlying read instead of waiting to fill the buffer.
    read_chunk = getattr(resp, "read1", resp.read)
    body = bytearray()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Response body exceeded request deadline")
            _set_stream_socket_timeout(resp, remaining)
            try:
                chunk = read_chunk(65536)
            except TypeError:
                chunk = read_chunk()
                body.extend(chunk)
                if time.monotonic() > deadline:
                    raise TimeoutError("Response body exceeded request deadline")
                break
            body.extend(chunk)
            if time.monotonic() > deadline:
                raise TimeoutError("Response body exceeded request deadline")
            if not chunk:
                # Bounded HTTPResponse reads can return EOF without raising for a short Content-Length.
                missing = getattr(resp, "length", None)
                if isinstance(missing, int) and missing > 0:
                    raise http.client.IncompleteRead(b"", missing)
                break
    except http.client.IncompleteRead as err:
        body.extend(err.partial)
        raise
    finally:
        text = body.decode("utf-8", errors="replace")
        # Until the JSON is complete, the received character count is a conservative usage proxy.
        progress.content_chars = len(text)
    return text


def _parse_sse_text(raw_text: str) -> tuple[str, int, dict[str, Any]]:
    parts: list[str] = []
    reasoning_chars = 0
    usage: dict[str, Any] = {}
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line.startswith("data:"):
            continue
        payload_str = line[5:].strip()
        if not payload_str:
            continue
        if payload_str == "[DONE]":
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
    content_grace_seconds: float = 30.0,
    max_empty_reasoning_chars: int | None = None,
    empty_deadline_reserve_seconds: float = 0.0,
    progress: _ResponseProgress | None = None,
) -> tuple[str, int, dict[str, Any]]:
    parts: list[str] = []
    if progress is None:
        progress = _ResponseProgress()
    usage: dict[str, Any] = {}
    _set_stream_socket_timeout(resp, deadline - time.monotonic())
    last_sock_update = time.monotonic()
    last_had_content = False
    for raw_line in resp:
        now = time.monotonic()
        effective_deadline = deadline + content_grace_seconds if progress.content_chars > 0 else deadline
        if now > effective_deadline:
            raise _SSEDeadlineError(
                "SSE stream exceeded request deadline",
                reasoning_chars=progress.reasoning_chars,
                content_chars=progress.content_chars,
            )
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line.startswith("data:"):
            continue
        payload_str = line[5:].strip()
        if not payload_str:
            continue
        if payload_str == "[DONE]":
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
            progress.content_chars += len(text)
        progress.reasoning_chars += r_len
        if progress.content_chars == 0:
            if max_empty_reasoning_chars is not None and progress.reasoning_chars >= max_empty_reasoning_chars:
                raise _SSEDeadlineError(
                    "SSE stream exceeded empty reasoning cap",
                    reasoning_chars=progress.reasoning_chars,
                    content_chars=progress.content_chars,
                )
            if (
                empty_deadline_reserve_seconds > 0.0
                and progress.reasoning_chars >= 6000
                and (deadline - time.monotonic()) < empty_deadline_reserve_seconds
            ):
                raise _SSEDeadlineError(
                    "SSE stream reached empty-content deadline guard",
                    reasoning_chars=progress.reasoning_chars,
                    content_chars=progress.content_chars,
                )
        has_content_now = progress.content_chars > 0
        now_after = time.monotonic()
        if (has_content_now and not last_had_content) or (now_after - last_sock_update >= 3.0):
            next_deadline = deadline + content_grace_seconds if has_content_now else deadline
            _set_stream_socket_timeout(resp, next_deadline - now_after)
            last_sock_update = now_after
            last_had_content = has_content_now
    return "".join(parts), progress.reasoning_chars, usage


def strip_thinking_tags(text: str) -> str:
    cleaned = _THINK_BLOCK_RE.sub("", text)
    if "<think>" in cleaned.lower():
        cleaned = _THINK_UNCLOSED_RE.sub("", cleaned)
    return cleaned.strip()


def _escape_invalid_json_backslashes(text: str) -> str:
    return _JSON_ESCAPE_TOKEN_RE.sub(lambda m: r"\\" if m.group(0) == "\\" else m.group(0), text)


def _try_parse_json_dict(raw: str) -> dict[str, Any] | None:
    if not raw:
        return None
    escaped = _escape_invalid_json_backslashes(raw)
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


def _find_matching_brace(text: str, start: int) -> int:
    depth = 0
    in_str = False
    escape = False
    length = len(text)
    for i in range(start, length):
        ch = text[i]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _is_nested_in_unclosed_json_prefix(
    text: str,
    open_idx: int,
    cand_start: int,
    cand_end: int,
) -> bool:
    stack: list[str] = []
    i = open_idx
    last_tok = ""
    has_expected_key = False
    in_unclosed_str = False
    while i < cand_start:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch == "{":
            if stack and not (
                (stack[-1] == "{" and last_tok == ":")
                or (stack[-1] == "[" and last_tok in {"[", ","})
            ):
                return False
            stack.append("{")
            last_tok = "{"
            i += 1
            continue
        if ch == "[":
            if not stack or not (
                (stack[-1] == "{" and last_tok == ":")
                or (stack[-1] == "[" and last_tok in {"[", ","})
            ):
                return False
            stack.append("[")
            last_tok = "["
            i += 1
            continue
        if ch == "}":
            if not stack or stack[-1] != "{":
                return False
            stack.pop()
            last_tok = "val"
            if not stack:
                return False
            i += 1
            continue
        if ch == "]":
            if not stack or stack[-1] != "[":
                return False
            stack.pop()
            last_tok = "val"
            i += 1
            continue
        if ch == ":":
            if not stack or stack[-1] != "{" or last_tok != "key":
                return False
            last_tok = ":"
            i += 1
            continue
        if ch == ",":
            if not stack or last_tok != "val":
                return False
            last_tok = ","
            i += 1
            continue
        if ch == '"':
            if not stack:
                return False
            is_key_pos = stack[-1] == "{" and last_tok in {"{", ","}
            is_val_pos = (stack[-1] == "{" and last_tok == ":") or (
                stack[-1] == "[" and last_tok in {"[", ","}
            )
            if not (is_key_pos or is_val_pos):
                return False
            j = i + 1
            esc = False
            closed = False
            while j < cand_start:
                c2 = text[j]
                if esc:
                    esc = False
                elif c2 == "\\":
                    esc = True
                elif c2 == '"':
                    closed = True
                    break
                elif c2 in "\r\n":
                    return False
                j += 1
            if not closed:
                if is_val_pos:
                    in_unclosed_str = True
                    break
                return False
            if is_key_pos:
                if text[i + 1 : j] in _EXPECTED_JSON_KEYS:
                    has_expected_key = True
                last_tok = "key"
            else:
                last_tok = "val"
            i = j + 1
            continue
        if not stack:
            return False
        is_val_pos = (stack[-1] == "{" and last_tok == ":") or (
            stack[-1] == "[" and last_tok in {"[", ","}
        )
        if not is_val_pos:
            return False
        m_lit = _JSON_LITERAL_RE.match(text, i)
        if m_lit and m_lit.end() <= cand_start:
            i = m_lit.end()
            last_tok = "val"
            continue
        m_num = _JSON_NUM_RE.match(text, i)
        if m_num and m_num.end() <= cand_start:
            i = m_num.end()
            last_tok = "val"
            continue
        return False

    if not stack:
        return False
    in_val_slot = in_unclosed_str or (
        (stack[-1] == "{" and last_tok == ":")
        or (stack[-1] == "[" and last_tok in {"[", ","})
    )
    if not in_val_slot:
        return False
    if has_expected_key:
        return True
    tail = text[cand_end:].lstrip()
    return bool(tail) and tail[0] in {',', '"', "]", "}"}


def _scan_balanced_json_dicts(text: str) -> list[dict[str, Any]]:
    decoder = json.JSONDecoder(strict=False)
    found: list[dict[str, Any]] = []
    unclosed_opens: list[int] = []
    pos = 0
    length = len(text)
    while pos < length:
        idx = text.find("{", pos)
        if idx == -1:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
            if isinstance(obj, dict):
                if not any(
                    _is_nested_in_unclosed_json_prefix(text, open_idx, idx, end)
                    for open_idx in unclosed_opens
                ):
                    found.append(obj)
                pos = end
                continue
        except json.JSONDecodeError:
            pass
        close_idx = _find_matching_brace(text, idx)
        if close_idx != -1:
            parsed = _try_parse_json_dict(text[idx : close_idx + 1])
            if parsed is not None and not any(
                _is_nested_in_unclosed_json_prefix(text, open_idx, idx, close_idx + 1)
                for open_idx in unclosed_opens
            ):
                found.append(parsed)
            pos = close_idx + 1
            continue
        tail = text[idx + 1 :].lstrip()
        if tail.startswith('"'):
            unclosed_opens.append(idx)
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

    for match in reversed(list(_JSON_BLOCK_RE.finditer(stripped))):
        parsed = _try_parse_json_dict(match.group(1))
        if parsed is not None and _has_expected_json_key(parsed):
            return parsed

    escaped_stripped = _escape_invalid_json_backslashes(stripped)
    for candidate_text in (
        stripped,
        _TRAILING_COMMA_RE.sub(r"\1", stripped),
        escaped_stripped,
        _TRAILING_COMMA_RE.sub(r"\1", escaped_stripped),
    ):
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
