from __future__ import annotations

import io
import json
import tempfile
import time
import unittest
from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import replace
from errno import EACCES, EROFS
from http.client import HTTPResponse, IncompleteRead
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request

from scripts.simulate_platform_budget import (
    ReplayCall,
    _extract_scenario_traces,
    _replay_21_scenarios,
    simulate_log_to_five_model_platform,
)
from submission_agent.app import runner
from submission_agent.config import PipelineConfig, RuntimeEnv
from submission_agent.detectors.sequence_detectors import C2BeaconDetector, RansomwareFileBurstDetector
from submission_agent.detectors.ta_semantics import _classify_event_tactics, build_semantic_ta_pool
from submission_agent.detectors.universal_rules import BG_SUPPRESSIBLE_RULES, evaluate_universal_rules
from submission_agent.env.baseline import CrossScenarioBaseline
from submission_agent.env.cluster_ranking import select_stratified_clusters
from submission_agent.env.graph_builder import ScenarioEntityGraph
from submission_agent.env.models import EntityCluster, norm_ext_domain
from submission_agent.env.templates import build_entity_key, build_template_key, hash_template
from submission_agent.llm import catalog
from submission_agent.llm.budget import BudgetTracker
from submission_agent.llm.client import OpenAICompatClient, _PreservePostRedirectHandler, _SSEDeadlineError
from submission_agent.llm.router import ModelRouter, calibrate_max_tokens
from submission_agent.parsers import iter_normalized_events
from submission_agent.parsers.common import parse_numeric_timestamp
from submission_agent.parsers.registry import ParserRegistry
from submission_agent.parsers.structured_logs import sniff_log_format
from submission_agent.parsers.windows_xml import parse_windows_xml_record
from submission_agent.schema import CandidateHit, IndexedRef, NormalizedEvent, ScenarioPrediction, is_benign_infra_domain

DS = "deepseek-v4.1-flash"
HYF = "hy4-flash"
GLM = "glm-5.3"
GLMF = "glm-5.3-flash"
MODELS = [DS, GLM, "hy4", HYF, GLMF]


def _response(payload: dict | None = None) -> io.BytesIO:
    message = {"content": json.dumps(payload or {"verdict": "benign", "confirmed_clusters": []})}
    return io.BytesIO(json.dumps({
        "choices": [{"message": message}],
        "usage": {"prompt_tokens": 123, "completion_tokens": 51},
    }).encode())


class TestV23BudgetAndRouter(unittest.TestCase):
    def setUp(self) -> None:
        self.budget = BudgetTracker()
        self.client = OpenAICompatClient(
            base_url="https://model.invalid/v1", api_key="dummy", budget=self.budget,
            max_retries=0, max_inflight_requests=8,
        )
        self.cfg = PipelineConfig.load(environ={})
        self.router = ModelRouter(client=self.client, config=self.cfg, available_models=MODELS)
        self.messages = [{"role": "user", "content": "测" * 135 + "x"}]

    def test_config_roles_and_caps(self) -> None:
        for profile in ("default", "rule_only", "leave_one_out"):
            self.assertEqual(PipelineConfig.load(profile=profile, environ={}).analyzer, "aptagent_v23")
        self.assertEqual(self.cfg.harness["max_events_in_adjudicator"], 140)
        self.assertEqual(self.cfg.budget["tail_reserve_per_scenario"], 0.22)
        self.assertEqual(self.cfg.llm["max_inflight_requests"], 8)
        self.assertEqual(self.cfg.llm["max_tokens"], 6144)
        roles = {
            "triage": ([DS, HYF, GLMF, GLM], 4096),
            "blindspot_audit": ([DS, HYF, GLM, GLMF], 4096),
            "investigator": ([DS, GLM, "hy4", GLMF, HYF], 6144),
            "challenge": ([GLM, "hy4", DS, HYF, GLMF], 4096),
            "adjudicator": (MODELS, 6144),
            "ta_specialist": (MODELS, 6144),
        }
        for role, (models, tokens) in roles.items():
            with self.subTest(role=role):
                rc = self.cfg.resolve_llm_role(role)
                self.assertEqual((rc.models, rc.reasoning_effort, rc.max_tokens), (models, "low", tokens))
                self.assertEqual(rc.model_reasoning_effort, {})
        self.assertEqual(catalog.get_model_spec("hy4").default_effort, "low")
        limited_spec = catalog.ModelSpec("test", 1, 1, ("low", "high"), False, "high")
        with mock.patch.object(catalog, "get_model_spec", return_value=limited_spec):
            self.assertEqual(catalog.safe_reasoning_effort("test", "medium"), "low")
        for override in ({}, {"AGENT_BUDGET_CNY": "200"}):
            cfg = PipelineConfig.load(environ=override)
            self.assertEqual(cfg.effective_budget_bounds(3), (3.0, 2.76, 2.925))
            self.assertEqual(cfg.effective_budget_bounds(21), (20.0, 18.80, 19.50))
        cfg = PipelineConfig.load(environ={"AGENT_BUDGET_CNY": "1.5"})
        self.assertEqual(cfg.effective_budget_bounds(21), (1.5, 1.38, 1.4625))

    def test_shared_estimate_matches_client_parallel_reservations(self) -> None:
        in_tokens = 200
        for effort, expected_out in {"none": 1000, "low": 2200, "medium": 3200, "high": 6144, "max": 6144}.items():
            with self.subTest(effort=effort):
                pt, ct, cost = catalog.estimate_request_cost_cny(DS, self.messages, reasoning_effort=effort, max_tokens=6144)
                self.assertEqual((pt, ct), (in_tokens, expected_out))
                self.assertEqual(cost, self.router.estimate_call_cost(DS, self.messages, effort=effort, max_tokens=6144))
        self.assertEqual(catalog.estimate_request_cost_cny(GLM, [], reasoning_effort="none", max_tokens=2048)[:2], (64, 2048))

        rendezvous = Barrier(3)
        expected = {model: self.router.estimate_call_cost(model, self.messages, max_tokens=6144) for model in MODELS[:3]}
        for model, cost in expected.items():
            self.assertEqual(cost, catalog.estimate_request_cost_cny(model, self.messages, max_tokens=6144)[2])

        def answer(*args: object, **kwargs: object) -> io.BytesIO:
            rendezvous.wait(timeout=2)
            return _response()

        def vote(model: str) -> bool:
            return self.router.call_structured(
                role="triage", model=model, messages=self.messages, max_tokens_override=6144,
                scenario_budget_remaining_cny=expected[model], scenario_name="parallel",
                allow_fallback=False,
            ).ok

        with mock.patch("urllib.request.urlopen", side_effect=answer), ThreadPoolExecutor(max_workers=3) as executor:
            self.assertEqual(list(executor.map(vote, expected)), [True] * 3)
        self.assertEqual(self.budget.reserved_cny, 0.0)
        self.assertGreater(self.budget.scenario_spent_cny("parallel"), 0.0)

    def test_uncommitted_pool_never_reuses_tail_or_live_reservations(self) -> None:
        budget = BudgetTracker(max_budget_cny=2.0, effective_budget_override=2.0)
        active = {"a": 0.8, "b": 1.2}
        self.assertEqual(budget.compute_uncommitted_pool(active, unstarted_scenarios=1, scenario_workers=3), 0.0)
        a = budget.reserve(0.5, scenario_name="a")
        outside = budget.reserve(0.1, scenario_name="outside")
        assert a is not None and outside is not None
        self.assertAlmostEqual(budget.compute_uncommitted_pool({"a": 0.8}, unstarted_scenarios=1), 1.1)
        budget.release(outside, scenario_name="outside")
        budget.settle(a, DS, 100_000, 0, scenario_name="a")
        self.assertAlmostEqual(budget.compute_uncommitted_pool({"a": 0.8}, unstarted_scenarios=1), 1.2)
        budget = BudgetTracker(max_budget_cny=20, effective_budget_override=18.80)
        self.assertAlmostEqual(budget.allocate_scenario_budget(21), 18.8 / 21 * 1.25)
        self.assertAlmostEqual(budget.allocate_scenario_budget(21, complexity_weight=0.5), 18.8 / 21 * 0.85)
        self.assertAlmostEqual(budget.allocate_scenario_budget(21, complexity_weight=1.45), 18.8 / 21 * 1.35)
        self.assertEqual(budget.allocate_scenario_budget(1), 1.45)
        self.assertLessEqual(budget.allocate_scenario_budget(1, available_pool_cny=0.04), 0.04)

    def test_budget_downgrades_are_affordable_and_avoid_glm_flash(self) -> None:
        cases = (
            (GLM, 0.020, DS, "none"),
            (GLM, 0.006, HYF, "low"),
            ("hy4", 0.020, HYF, "low"),
            (DS, 0.010, DS, "none"),
            (DS, 0.006, HYF, "low"),
        )
        for original, allowance, fallback, effort in cases:
            with self.subTest(original=original, allowance=allowance):
                with mock.patch("urllib.request.urlopen", return_value=_response()) as send:
                    result = self.router.call_structured(
                        role="triage", model=original, messages=self.messages,
                        scenario_budget_remaining_cny=allowance, scenario_name="downgrade",
                    )
                self.assertTrue(result.ok)
                self.assertEqual((result.model, result.effort), (fallback, effort))
                send.assert_called_once()
        self.assertNotEqual(self.router.pick_fallback_model("adjudicator", GLM, strong_tier=False), GLMF)

    def test_global_budget_skip_tries_affordable_downgrade(self) -> None:
        # With a one-character prompt, DeepSeek low needs ¥0.01773 and none needs ¥0.00813.
        for remaining, available, expected in (
            (0.012, MODELS, (DS, "none")),
            (0.006, MODELS, (HYF, "low")),
            (0.007, [DS, GLMF], (GLMF, "low")),
        ):
            with self.subTest(remaining=remaining):
                budget = BudgetTracker(max_budget_cny=1.0, effective_budget_override=remaining)
                client = OpenAICompatClient(base_url="https://model.invalid", api_key="dummy", budget=budget)
                router = ModelRouter(client=client, config=self.cfg, available_models=available)
                with mock.patch("urllib.request.urlopen", return_value=_response()) as send:
                    result = router.call_structured(
                        role="triage", model=DS, messages=[{"role": "user", "content": "x"}],
                        scenario_budget_remaining_cny=0.1,
                    )
                self.assertTrue(result.ok, result.error)
                self.assertEqual((result.model, result.effort), expected)
                send.assert_called_once()

    def test_investigator_flash_failure_can_escalate_to_affordable_strong_model(self) -> None:
        for available, allowance, expected in (
            (MODELS, 0.10, GLM),
            ([DS, "hy4", HYF, GLMF], 0.10, "hy4"),
            (MODELS, 0.04, GLMF),
        ):
            with self.subTest(allowance=allowance, expected=expected):
                router = ModelRouter(client=self.client, config=self.cfg, available_models=available)
                unavailable = HTTPError("https://model.invalid", 503, "Unavailable", {}, io.BytesIO())
                with mock.patch("urllib.request.urlopen", side_effect=[unavailable, _response()]) as send:
                    result = router.call_structured(
                        role="investigator", model=DS, messages=self.messages,
                        scenario_budget_remaining_cny=allowance,
                    )
                self.assertTrue(result.ok, result.error)
                self.assertEqual(result.model, expected)
                self.assertEqual([json.loads(call.args[0].data)["model"] for call in send.call_args_list], [DS, expected])

    def test_strong_roles_flash_option_and_compact_repair(self) -> None:
        for role in ("investigator", "blindspot_audit"):
            self.assertEqual(self.router.pick_model(role, preferred_order=[GLM]), GLM)
            self.assertNotEqual(self.router.pick_model(role, preferred_order=[GLM], flash_only=True), GLM)
            self.assertEqual(self.router.pick_diverse_panel(role, count=1, strong_tier=True, slot_preferences=[[GLM]]), [GLM])
        self.assertEqual(calibrate_max_tokens("low", 3072), 4096)
        self.assertEqual(calibrate_max_tokens("low", 6144), 6144)
        raw = "x" * 4000 + "OMIT" + "y" * 8000
        response_sequence = [
            _response({"verdict": "attack", "confirmed_clusters": []}),
            _response({"verdict": "attack", "confirmed_clusters": ["C002"]}),
        ]
        with mock.patch("urllib.request.urlopen", side_effect=response_sequence) as send:
            result = self.router.call_structured(
                role="triage", model=DS, messages=[{"role": "user", "content": raw}], valid_clusters={"C002"},
            )
        self.assertTrue(result.repaired)
        repair = json.loads(send.call_args.args[0].data)
        self.assertEqual(repair["max_tokens"], 2048)
        self.assertEqual(repair["messages"][0]["content"], "x" * 4000 + "\n...\n" + "y" * 8000)
        self.assertIn("C002", repair["messages"][-1]["content"])

    def test_client_outcomes_have_scenario_tags_and_model_local_timeout_cooling(self) -> None:
        def call(**options: object):
            return self.client.chat_completion_outcome(model=GLMF, messages=self.messages, role="triage", **options)

        with self.assertLogs("aptagent.llm", level="INFO") as logs:
            with mock.patch("urllib.request.urlopen", return_value=_response()):
                self.assertIsNotNone(call(scenario_name="case-a").response)
            self.assertEqual(call(scenario_name="case-b", scenario_budget_remaining_cny=0).error, "scenario_budget_exhausted")
            with mock.patch("urllib.request.urlopen", side_effect=_SSEDeadlineError("read timed out")):
                self.assertTrue(call(scenario_name="case-b").timed_out)
                self.assertFalse(self.client.is_provider_cooling(GLMF))
                self.assertTrue(call(scenario_name="case-a").timed_out)
                self.assertTrue(self.client.is_provider_cooling(GLMF))
                self.assertFalse(self.client.is_provider_cooling(GLM))
            error = HTTPError("https://model.invalid", 400, "Bad Request", {}, io.BytesIO(b"bad payload"))
            with mock.patch("urllib.request.urlopen", side_effect=error):
                self.assertIsNone(call(scenario_name="case-b").response)
        for status, scenario in (("ok", "case-a"), ("skip", "case-b"), ("timeout", "case-a"), ("error", "case-b")):
            self.assertTrue(any(f"LLM {status}:" in line and f"scen={scenario}" in line for line in logs.output))

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "client.log"
            path.write_text("\n".join(logs.output), encoding="utf-8")
            report = simulate_log_to_five_model_platform([path], num_scenarios=2)
        for scenario, spent in (("case-a", self.budget.scenario_spent_cny("case-a")), ("case-b", self.budget.scenario_spent_cny("case-b"))):
            self.assertAlmostEqual(report["per_scenario"][scenario]["local_cost_cny"], spent, places=9)

    def test_aimd_uses_rate_limits_and_recovers_after_four_successes(self) -> None:
        def reject(reason: bytes) -> None:
            error = HTTPError("https://model.invalid", 429, "Too Many Requests", {}, io.BytesIO(reason))
            with mock.patch("urllib.request.urlopen", side_effect=error):
                self.client.chat_completion_outcome(model=DS, messages=self.messages)

        reject(b"quota_exceeded")
        reject(b"upstream returned an unclassified error")
        self.assertEqual(self.client._max_inflight, 8)
        reject(b"limit of 3 concurrent requests")
        self.assertEqual(self.client._max_inflight, 3)
        with mock.patch("urllib.request.urlopen", side_effect=[_response() for _ in range(4)]):
            for _ in range(4):
                self.assertIsNotNone(self.client.chat_completion_outcome(model=DS, messages=self.messages).response)
        self.assertEqual(self.client._max_inflight, 4)

    def test_provider_effort_change_is_repriced_before_it_can_send(self) -> None:
        off = self.router.estimate_call_cost(DS, self.messages, effort="none")
        low = self.router.estimate_call_cost(DS, self.messages, effort="low")
        error = HTTPError("https://model.invalid", 400, "Bad Request", {}, io.BytesIO(b"unsupported reasoning_effort"))
        with mock.patch("urllib.request.urlopen", side_effect=error) as send:
            outcome = self.client.chat_completion_outcome(
                model=DS, messages=self.messages, reasoning_effort="none",
                scenario_budget_remaining_cny=off, scenario_name="compat",
            )
        send.assert_called_once()
        self.assertEqual(outcome.error, "scenario_budget_exhausted")
        self.assertEqual(self.budget.reserved_cny, 0.0)
        self.assertEqual(self.router.estimate_call_cost(DS, self.messages, effort="none"), low)
        with mock.patch("urllib.request.urlopen", return_value=_response()):
            outcome = self.client.chat_completion_outcome(
                model=DS, messages=self.messages, reasoning_effort="none",
                scenario_budget_remaining_cny=low, scenario_name="compat",
            )
        self.assertIsNotNone(outcome.response)
        assert outcome.response is not None
        self.assertEqual(outcome.response.reasoning_effort, "low")

    def test_redirect_blocks_cross_origin_and_preserves_same_origin_post(self) -> None:
        handler = _PreservePostRedirectHandler()
        for scheme, port in (("https", 443), ("http", 80)):
            req = Request(f"{scheme}://MODEL.invalid/v1", data=b"test-body", headers={"Authorization": "Bearer dummy"})
            redirected = handler.redirect_request(req, None, 307, "Redirect", {}, f"{scheme}://model.invalid:{port}/v2")
            self.assertEqual((redirected.get_method(), redirected.data), ("POST", b"test-body"))
            self.assertEqual(redirected.get_header("Authorization"), "Bearer dummy")
        req = Request("https://model.invalid/v1", data=b"test-body", headers={"Authorization": "Bearer dummy"})
        for dest in ("https://other.invalid/v2", "https://model.invalid:444/v2", "http://model.invalid:443/v2"):
            for status in (301, 302, 303, 307, 308):
                with self.subTest(dest=dest, status=status):
                    with self.assertRaises(HTTPError):
                        handler.redirect_request(req, None, status, "Redirect", {}, dest)

    def test_interrupted_sse_settles_observed_content_and_reasoning(self) -> None:
        payload = {"choices": [{"delta": {"content": "c" * 300, "reasoning_content": "r" * 450}}]}

        class InterruptedSSE(io.BytesIO):
            headers = {"Content-Type": "text/event-stream"}

            def __iter__(self):
                yield b"data: " + json.dumps(payload).encode() + b"\n"
                raise read_error

        for read_error, expected_charge in (
            (IncompleteRead(b"", 9), 0.0024),
            (ConnectionResetError("connection reset"), 0.0024),
            (TimeoutError("read timed out"), 0.0036),
        ):
            scenario = type(read_error).__name__
            with self.subTest(error=scenario), mock.patch("urllib.request.urlopen", return_value=InterruptedSSE()):
                outcome = self.client.chat_completion_outcome(model=DS, messages=self.messages, scenario_name=scenario)
                self.assertIsNone(outcome.response)
                self.assertEqual(outcome.timed_out, isinstance(read_error, TimeoutError))
                self.assertAlmostEqual(outcome.charged_cny, expected_charge)
                self.assertAlmostEqual(self.budget.scenario_spent_cny(scenario), expected_charge)
                self.assertEqual(self.budget.reserved_cny, 0.0)

    def test_non_sse_deadline_bounds_each_chunk_and_charges_partial_read(self) -> None:
        now = time.monotonic()
        socket_timeouts: list[float] = []
        read_sizes: list[int] = []
        fragment = b'{"choices":[{"message":{"content":"'.ljust(6000, b"x")

        class SlowJSON(io.BytesIO):
            headers = {"Content-Type": "application/json"}
            _sock = SimpleNamespace(settimeout=socket_timeouts.append)

            def read1(self, n: int = -1) -> bytes:
                return self.read(n)

            def read(self, n: int = -1) -> bytes:
                nonlocal now
                read_sizes.append(n)
                if n < 0:
                    now += 10.25
                    return _response().getvalue()
                if len(read_sizes) == 1:
                    now += 9.75
                    return fragment
                now += 0.5
                return b""

        with (
            mock.patch("submission_agent.llm.client.time.monotonic", side_effect=lambda: now),
            mock.patch("urllib.request.urlopen", return_value=SlowJSON()),
        ):
            outcome = self.client.chat_completion_outcome(
                model=DS, messages=self.messages, max_wait_seconds=10.0, scenario_name="slow-json",
            )
        self.assertTrue(outcome.timed_out)
        self.assertIsNone(outcome.response)
        self.assertEqual(len(read_sizes), 2)
        self.assertTrue(all(0 < n <= 65536 for n in read_sizes))
        self.assertEqual(socket_timeouts, [10.0, 0.25])
        self.assertAlmostEqual(outcome.charged_cny, 0.0164)
        self.assertAlmostEqual(self.budget.scenario_spent_cny("slow-json"), 0.0164)
        self.assertEqual(self.budget.reserved_cny, 0.0)

    def test_non_sse_short_content_length_charges_partial_read(self) -> None:
        fragment = b'{"choices":[{"message":{"content":"'.ljust(600, b"x")
        wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 700\r\n\r\n" + fragment
        response = HTTPResponse(SimpleNamespace(makefile=lambda _: io.BytesIO(wire)))
        response.begin()
        with mock.patch("urllib.request.urlopen", return_value=response):
            outcome = self.client.chat_completion_outcome(model=DS, messages=self.messages, scenario_name="short-json")
        self.assertIsNone(outcome.response)
        self.assertIn("IncompleteRead", outcome.error)
        self.assertAlmostEqual(outcome.charged_cny, 0.002)
        self.assertAlmostEqual(self.budget.scenario_spent_cny("short-json"), 0.002)
        self.assertEqual(self.budget.reserved_cny, 0.0)


class TestV23Runner(unittest.TestCase):
    def test_complexity_floor_and_atomic_checkpoint_survive_workflow_failure(self) -> None:
        graph_weights = {"lotl": (["host"], 0.79, 0.95), "single": (["host"], 0.88, 0.95), "multi": (["host", "other"], 0.88, 1.15)}
        checkpoint = ScenarioPrediction(physical_id_set=["pr-one"])

        def prebuild(_worker: object, args: tuple) -> Future:
            name = args[0]
            hosts, score, _ = graph_weights[name]
            graph = ScenarioEntityGraph(name)
            graph.clusters = [EntityCluster("C001", hosts, 0, 1, score, max_rule_score=score)]
            future = Future()
            future.set_result((graph, 0.1))
            return future

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            answer_root = root / "answers"
            scenarios = []
            for name in graph_weights:
                idx = root / f"{name}.json"
                idx.write_text(json.dumps({"pr-one": {"filepath": "synthetic.log", "linenumber": 1}}))
                scenarios.append((name, idx, root))

            def run_workflow(ctx):
                pred_path = answer_root / ctx.scenario_name / "predict.json"
                self.assertEqual(json.loads(pred_path.read_text()), checkpoint.to_submission_dict())
                if ctx.scenario_name == "lotl":
                    pred_path.write_text("not json")
                    raise RuntimeError("synthetic workflow interruption")
                return checkpoint, None

            with (
                mock.patch.object(runner, "discover_scenarios", return_value=scenarios),
                mock.patch.object(runner.CrossScenarioBaseline, "build", return_value=CrossScenarioBaseline()),
                mock.patch.object(runner, "_PROCESS_GRAPH_MIN_INDEX_BYTES", 1),
                mock.patch.object(runner, "ProcessPoolExecutor") as pool,
                mock.patch.object(runner, "emit_deterministic_prediction", return_value=checkpoint),
                mock.patch.object(runner, "run_scenario_workflow", side_effect=run_workflow),
                self.assertLogs("aptagent.app.runner", level="INFO") as logs,
            ):
                pool.return_value.submit.side_effect = prebuild
                code, meta = runner.run_scenarios(
                    data_root=root, answer_root=answer_root, config=PipelineConfig(),
                    runtime_env=RuntimeEnv("", "", "https://model.invalid", "dummy", MODELS),
                )
            self.assertEqual(code, 1)
            self.assertTrue(meta["lotl"]["error"])
            self.assertEqual(meta["lotl"]["fallback_ids"], 1)
            self.assertEqual((answer_root / "done.txt").read_bytes(), b"")
            self.assertFalse(list(answer_root.rglob("*.tmp")))
            for name, (_, _, weight) in graph_weights.items():
                self.assertEqual(json.loads((answer_root / name / "predict.json").read_text()), checkpoint.to_submission_dict())
                self.assertTrue(any(f"scenario={name} budget=" in line and f"w={weight:.2f}" in line for line in logs.output))


class TestV23Parsers(unittest.TestCase):
    def test_bash_preamble_does_not_shift_indexed_ordinals(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".bash_history").write_text("preamble\n# note\n\n#1700000000\necho one\necho continued\n#1700000001\necho two\n")
            (root / "plain.bash_history").write_text("echo plain\necho next\n")
            index = root / "Label_Index.json"
            index.write_text(json.dumps({
                "first": {"filepath": ".bash_history", "linenumber": 1},
                "second": {"filepath": ".bash_history", "linenumber": 2},
                "plain": {"filepath": "plain.bash_history", "linenumber": 2},
            }))
            events = {ev.physical_id: ev for ev in iter_normalized_events(index, root)}
        self.assertEqual(events["first"].timestamp, 1_700_000_000)
        self.assertEqual(events["first"].command_line, "echo one\necho continued")
        self.assertEqual(events["second"].command_line, "echo two")
        self.assertEqual(events["plain"].command_line, "echo next")

    def test_sysmon_guid_fields_and_graph_join(self) -> None:
        parent = "abcdef01-2345-6789-abcd-ef0123456789"
        child = "abcdef02-2345-6789-abcd-ef0123456789"

        def parse(pid: str, event: str, fields: dict[str, str]) -> NormalizedEvent:
            data = "".join(f'<Data Name="{key}">{value}</Data>' for key, value in fields.items())
            return parse_windows_xml_record(IndexedRef(pid, "host/sysmon.xml", 1), {
                "raw_text": f"<Event><System><EventID>{event}</EventID></System><EventData>{data}</EventData></Event>",
            }, source_type="sysmon")

        src = parse("create-src", "1", {"ProcessGuid": "{" + parent.upper() + "}"})
        tgt = parse("create-tgt", "1", {"ProcessGuid": child, "ParentProcessGUID": "{" + parent.upper() + "}"})
        access = parse("action", "8", {"SourceProcessGUID": parent, "TargetProcessGuid": "{" + child.upper() + "}"})
        self.assertEqual((src.object_id, tgt.actor_id, access.object_id, access.extra["TargetProcessGuid"]), (parent, parent, parent, child))
        tgt.object_id = "{" + child.upper() + "}"
        access.extra["TargetProcessGuid"] = child
        graph = ScenarioEntityGraph("guid")
        graph._attach_sysmon_events([src, tgt, access])
        source_key = graph.proc_by_sysmon_guid[("host", parent)]
        target_key = graph.proc_by_sysmon_guid[("host", child)]
        self.assertIn((source_key, target_key, "Sysmon:8"), graph.proc_injection_edges)

    def test_execution_pid_fallback_and_sysmon_security_exclusions(self) -> None:
        ref = IndexedRef("pid", "host/windows.xml", 1)
        events = [
            ("Microsoft-Windows-WMI-Activity/Operational", "5861", "WinWMI", "321"),
            ("Microsoft-Windows-TaskScheduler/Operational", "106", "WinTask", "321"),
            ("Microsoft-Windows-WinRM/Operational", "91", "WinRM", "321"),
            ("Microsoft-Windows-Windows Defender/Operational", "5007", "WinDef", "321"),
            ("Microsoft-Windows-PowerShell/Operational", "4103", "WinPS", "321"),
            ("Microsoft-Windows-PowerShell/Operational", "4104", "WinPS", "321"),
            ("Microsoft-Windows-Sysmon/Operational", "8", "Sysmon", ""),
            ("Security", "4624", "WinSec", ""),
        ]
        for channel, event_id, prefix, pid in events:
            with self.subTest(channel=channel, event_id=event_id):
                event = parse_windows_xml_record(ref, {"raw_text":
                    f'<Event><System><EventID>{event_id}</EventID><Channel>{channel}</Channel>'
                    '<Execution ProcessID="321"/></System></Event>',
                })
                self.assertEqual((event.event_type, event.pid), (f"{prefix}:{event_id}", pid))

    def test_eve_requires_signatures_and_does_not_steal_process_json(self) -> None:
        eve = {"event_type": "alert", "src_ip": "192.0.2.5", "flow_id": 33, "alert": {"signature": "Test"}}
        generic = [
            {"event_type": "audit", "src_ip": "192.0.2.5", "proto": "TCP"},
            {"event_type": "flow", "src_ip": "192.0.2.5"},
            {"event_type": "alert", "src_ip": "192.0.2.5", "proto": "TCP", "process": "demo", "cmdline": "demo --status"},
            {"event_type": "flow", "src_ip": "192.0.2.5", "flow_id": 2, "command_line": "demo --status"},
            {"event_type": "flow", "proto": "TCP", "cmd": "demo --status"},
            {"event_type": "flow", "proto": "TCP", "command": "demo --version"},
        ]
        for suffix in (".log", ".jsonl"):
            path = "host/mixed" + suffix
            parser, _ = ParserRegistry.resolve(path, sample_lines=[json.dumps(eve)])
            ref = IndexedRef("mixed", path, 1)
            self.assertEqual(parser(ref, eve).source_type, "ids_alert")
            for obj in generic:
                with self.subTest(suffix=suffix, obj=obj):
                    self.assertEqual(sniff_log_format(path, [json.dumps(obj)]), "jsonl_generic")
                    parsed = parser(ref, obj)
                    self.assertEqual(parsed.source_type, "structured_json")
                    command_keys = ("command_line", "cmdline", "cmd", "command")
                    self.assertEqual(parsed.command_line, next((obj[key] for key in command_keys if key in obj), ""))

    def test_zeek_tsv_custom_unset_empty_and_literal_default_marker(self) -> None:
        headers = [r"#separator \x09", "#set_separator\t,", "#path\tdns",
                   "#unset_field\tMISSING", "#empty_field\tBLANK",
                   "#fields\tts\tid.orig_h\tid.resp_h\tquery\tanswers",
                   "#types\ttime\taddr\taddr\tstring\tvector[string]"]
        row = "1700000000\tMISSING\tBLANK\t-\tMISSING,192.0.2.4,-,BLANK"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "dns.log").write_text("\n".join([*headers, row]))
            index = root / "Label_Index.json"
            index.write_text(json.dumps({"row": {"filepath": "dns.log", "linenumber": len(headers) + 1}}))
            event, = iter_normalized_events(index, root)
        self.assertEqual((event.source_type, event.src_ip, event.dst_ip), ("zeek_dns", "", ""))
        self.assertEqual(event.extra["answers"], ["192.0.2.4", "-"])
        self.assertEqual(event.timestamp, 1_700_000_000)

    def test_timestamp_rejects_nonfinite_values_but_preserves_finite_units(self) -> None:
        for value in (float("nan"), float("inf"), -float("inf"), "NaN", "Infinity", "-Inf", "1e3000"):
            with self.subTest(value=value):
                self.assertIsNone(parse_numeric_timestamp(value))
        for value in (1700000000, "1700000000000", 1700000000000000, 1700000000000000000):
            self.assertEqual(parse_numeric_timestamp(value), 1_700_000_000)


class TestV23BaselineAndRules(unittest.TestCase):
    def test_read_only_shared_memory_falls_back_to_full_online_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scenarios = []
            for name in ("first", "second", "third"):
                data = root / name
                data.mkdir()
                (data / ".bash_history").write_text("echo online\n", encoding="utf-8")
                index = data / "Label_Index.json"
                index.write_text(json.dumps({"row": {"filepath": ".bash_history", "linenumber": 1}}), encoding="utf-8")
                scenarios.append((name, index, data))
            for error in (PermissionError(EACCES, "Permission denied", "/dev/shm"), OSError(EROFS, "Read-only file system", "/dev/shm")):
                with self.subTest(error=error), mock.patch("submission_agent.env.baseline.ProcessPoolExecutor", side_effect=error):
                    baseline = CrossScenarioBaseline.build(scenarios, use_prior=False, max_workers=2)
                    self.assertEqual(baseline.num_online_scenarios, len(scenarios))
                    self.assertEqual(set(baseline.per_scenario_counts), {name for name, _, _ in scenarios})
                    self.assertEqual(list(baseline.online_df.values()), [3])
                    self.assertEqual(baseline.modality_online_df["bash_history"], 3)

    @staticmethod
    def _baseline(key: str, a: int, b: int, average: int, *, count: int = 1, peers: int = 20) -> CrossScenarioBaseline:
        return CrossScenarioBaseline(
            num_online_scenarios=21, num_prior_scenarios=3,
            prior_df={key: a}, prior_family_scenarios={"zeek": 3},
            online_df=Counter({key: b + 1}), online_total=Counter({key: b * average + count}),
            per_scenario_counts={"case": {key: count}},
            modality_online_df=Counter({"zeek": peers + 1}), per_scenario_modalities={"case": {"zeek"}},
        )

    def test_n21_template_thresholds_and_comparable_peer_transition(self) -> None:
        for a, b, avg, rule, strong, score in (
            (2, 1, 1, True, True, 0.0), (1, 2, 1, True, True, 0.0),
            (0, 9, 3, False, True, 0.0), (0, 13, 4, True, True, 0.0),
            (0, 5, 5, True, True, 0.0), (0, 2, 3, False, False, 0.62),
            (0, 4, 1, False, False, 0.52), (0, 5, 2, False, False, 0.52),
            (0, 6, 2, False, False, 0.0),
        ):
            with self.subTest(a=a, b=b, avg=avg):
                base = self._baseline("tpl", a, b, avg)
                stats = base.template_evidence_stats("case", "tpl", source_family="zeek")
                self.assertEqual(stats, dict(local_count=1, a_df=a, b_other=b, online_other=20, other_avg=avg, is_strong_bg=strong))
                self.assertEqual(base.should_suppress_rule("case", "tpl", source_family="zeek"), rule)
                self.assertEqual(base.novelty_score("case", "tpl", source_family="zeek"), score)
        for peers, suppressed in ((4, True), (5, False)):
            base = self._baseline("tpl", 2, 0, 0, peers=peers)
            self.assertEqual(base.should_suppress_rule("case", "tpl", source_family="zeek"), suppressed)
        base = self._baseline("tpl", 0, 2, 3, count=8)
        self.assertEqual(base.novelty_score("case", "tpl", source_family="zeek"), 0.48)
        base = self._baseline("tpl", 0, 4, 1, count=4)
        self.assertGreater(base.novelty_score("case", "tpl", source_family="zeek"), 0)
        self.assertEqual(base.novelty_score("case", "tpl", source_family="zeek", local_count=5), 0.0)

    def test_prior_image_is_only_overridable_on_high_risk_paths(self) -> None:
        base = CrossScenarioBaseline(num_online_scenarios=21, prior_image_df={"one": 1, "two": 2})
        for key in ("one", "two"):
            self.assertFalse(base.is_novel_image("case", key, image_path="/usr/bin/python3"))
            for path in ("/tmp/update", "/dev/shm/helper", "C:/Users/Public/helper.exe", "C:/Users/Jane/AppData/Roaming/helper.exe"):
                self.assertTrue(base.is_novel_image("case", key, image_path=path))
        base.online_image_df["known-peer"] = 1
        self.assertTrue(base.is_novel_image("case", "known-peer", image_path="/usr/bin/demo", local_count=14))
        self.assertFalse(base.is_novel_image("case", "known-peer", image_path="/usr/bin/demo", local_count=15))

    def test_private_lateral_flow_cannot_override_strong_background(self) -> None:
        event = NormalizedEvent("smb", "host/conn.log", 1, "zeek_conn", event_type="zeek:conn",
                                dst_ip="10.23.0.41", src_ip="10.23.0.42", dst_port="445")
        self.assertIsNone(build_entity_key(event))
        self.assertEqual(build_entity_key(replace(event, dst_ip="192.0.2.9")), "ent:ip|192.0.2.9")
        tpl = build_template_key(event)
        assert tpl is not None
        key = hash_template(tpl)
        base = self._baseline(key, 2, 1, 1)
        ent_hash = hash_template("ent:int_lat|10.23.0.41:445")
        self.assertEqual(base.novelty_score("case", key, source_family="zeek", entity_hash=ent_hash), 0.0)
        graph = ScenarioEntityGraph("case")
        graph.baseline = base
        graph.events[event.physical_id] = event
        self.assertTrue(graph.template_evidence_stats(event.physical_id)["is_strong_bg"])

    def test_cloud_domains_are_not_rare_upload_or_beacon_candidates(self) -> None:
        detector = C2BeaconDetector()
        valid_ids = set()
        for i, suffix in enumerate(("amazonaws.com", "cloudfront.net", "cloudflare.com", "azure.com", "azureedge.net", "googleapis.com", "github.com", "githubusercontent.com")):
            domain = "asset." + suffix
            with self.subTest(domain=domain):
                self.assertTrue(is_benign_infra_domain(domain.upper() + ".:443"))
                self.assertTrue(is_benign_infra_domain(suffix))
                self.assertFalse(is_benign_infra_domain("not" + suffix))
                self.assertEqual(norm_ext_domain(domain), "")
                ev = NormalizedEvent(f"flow-{i}", "host/conn.log", 1, "zeek_conn", host="host", timestamp=i * 15,
                                     dst_ip="192.0.2.4", dst_port="443", domain=domain, extra={"orig_bytes": 200_000_000})
                self.assertIsNone(build_entity_key(ev))
                self.assertFalse(any(h.rule_id.startswith("EXFIL_") for h in evaluate_universal_rules(ev)))
                detector.observe(replace(ev, image_path="/usr/bin/demo", extra={"orig_bytes": 1800}))
                valid_ids.add(ev.physical_id)
        self.assertEqual(detector.finalize(valid_ids), [])

    def test_scp_and_webshell_precision(self) -> None:
        proc = NormalizedEvent("proc", "host/ecar.json", 1, "ecar", event_type="eCAR:PROCESS:CREATE")

        def hits(event: NormalizedEvent) -> set[str]:
            return {h.rule_id for h in evaluate_universal_rules(event)}

        for host in ("10.7.0.1", "172.19.0.1", "192.168.1.1", "intranet.local", "backup.corp", "localhost", "[fd00::1]"):
            with self.subTest(host=host):
                cmd = f"scp /tmp/archive-192.0.2.4.tar user@{host}:/incoming/"
                self.assertNotIn("EXFIL_CMD_UPLOAD", hits(replace(proc, command_line=cmd)))
        for host in ("192.0.2.4", "transfer.example.net", "[2001:4860::1]"):
            cmd = f"scp /tmp/archive.tar user@{host}:/incoming/"
            self.assertIn("EXFIL_CMD_UPLOAD", hits(replace(proc, command_line=cmd)))
        for parent in ("/usr/bin/java", "/usr/bin/node"):
            ev = replace(proc, parent_image=parent, image_path="/usr/bin/python3", command_line="python3 worker.py")
            self.assertNotIn("EXEC_WEBSHELL_CHILD", hits(ev))
            self.assertNotIn("EXEC_WEBSHELL_CHILD", hits(replace(ev, command_line="python3 /var/www/worker.py")))
            self.assertNotIn("EXEC_WEBSHELL_CHILD", hits(replace(ev, command_line='python3 -c "print(1)"')))
            self.assertNotIn("EXEC_WEBSHELL_CHILD", hits(replace(ev, image_path="/bin/sh")))
        for parent, extra in (
            ("/usr/sbin/nginx", {}),
            (r"C:\Windows\System32\inetsrv\w3wp.exe", {}),
            ("/usr/bin/java", {"ParentCommandLine": "java org.apache.catalina.startup.Bootstrap"}),
            ("/usr/bin/java", {"parent_command_line": "java -jar /opt/jetty/start.jar"}),
        ):
            with self.subTest(parent=parent, extra=extra):
                ev = replace(proc, parent_image=parent, extra=extra, image_path="/usr/bin/python3")
                self.assertIn("EXEC_WEBSHELL_CHILD", hits(ev))
                self.assertNotIn("EXEC_WEBSHELL_CHILD", hits(replace(ev, image_path="/usr/bin/curl")))


class TestV24TrackA(unittest.TestCase):
    def test_daemon_suppression_survives_scanning_and_slicing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            index = root / "Label_Index.json"
            peer_index = root / "Peer_Index.json"
            rows = [
                {
                    "timestamp": 1_700_000_000 + (i // 4 * 3600 if spread else i),
                    "hostname": f"work-{i % 2}.example",
                    "object": "PROCESS", "action": "CREATE", "properties": {"image_path": path},
                }
                for path, spread in (
                    ("/usr/sbin/helperd", True),
                    ("/home/alice/downloads/tool", True),
                    ("/usr/bin/indexer", False),
                )
                for i in range(16)
            ]
            (root / "ecar.json").write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
            index.write_text(json.dumps({
                f"proc-{i}": {"filepath": "ecar.json", "linenumber": i} for i in range(1, len(rows) + 1)
            }), encoding="utf-8")
            peer_index.write_text("{}", encoding="utf-8")
            full = CrossScenarioBaseline.build(
                [("case", index, root), ("peer", peer_index, root)], use_prior=False, max_workers=1,
            )
            template_ids = {
                ev.image_path: hash_template(key)
                for ev in iter_normalized_events(index, root)
                if (key := build_template_key(ev)) is not None
            }

        baseline = full.slice_for_scenario("case")
        daemon = template_ids["/usr/sbin/helperd"]
        self.assertTrue(baseline.should_suppress_rule("case", daemon))
        self.assertTrue(baseline.is_strong_background("case", daemon))
        self.assertTrue(baseline.template_evidence_stats("case", daemon)["is_strong_bg"])
        self.assertEqual(baseline.novelty_score("case", daemon), 0.0)
        self.assertFalse(baseline.should_suppress_rule("case", daemon, entity_hash="unseen-entity"))
        self.assertGreater(baseline.novelty_score("case", daemon, entity_hash="unseen-entity"), 0.0)
        for path in ("/home/alice/downloads/tool", "/usr/bin/indexer"):
            with self.subTest(path=path):
                self.assertFalse(baseline.should_suppress_rule("case", template_ids[path]))
                self.assertGreater(baseline.novelty_score("case", template_ids[path]), 0.0)

    def test_image_novelty_does_not_count_windows_as_linux_peers(self) -> None:
        baseline = CrossScenarioBaseline(
            num_online_scenarios=21,
            modality_online_df=Counter({"auditd": 1, "syslog": 1, "sysmon": 19, "_proc": 20}),
            per_scenario_modalities={"case": {"auditd"}},
            online_image_df=Counter({"helper": 1}),
        ).slice_for_scenario("case")
        self.assertFalse(baseline.is_novel_image("case", "helper", source_family="auditd"))
        self.assertTrue(baseline.is_novel_image("case", "helper", source_family="sysmon"))
        drop = {"source_family": "auditd", "image_path": "/tmp/helper"}
        self.assertFalse(baseline.is_novel_image("case", "helper", **drop))
        baseline.modality_online_df["syslog"] = 2
        self.assertTrue(baseline.is_novel_image("case", "helper", **drop))

    def test_stratified_pool_folds_endpoint_sources_and_prefers_rich_rare_activity(self) -> None:
        graph = ScenarioEntityGraph("ranking")
        graph.clusters = [
            EntityCluster(cid, ["workstation"], 0, 1, 1.0, modalities=mods, **kwargs)
            for cid, mods, kwargs in (
                ("top", ["sysmon"], {}),
                ("host", ["ecar"], {}),
                ("endpoint-only", ["ecar", "sysmon", "win_xml"], {}),
                ("mixed", ["ecar", "zeek_dns"], {}),
                ("dns", ["zeek_dns"], dict(event_ids=["dns"], ext_ips=["192.0.2.10"], max_rule_score=0.90)),
                ("flow", ["zeek_conn"], dict(event_ids=["flow"], ext_ips=["192.0.2.20"], max_rule_score=0.82)),
                ("filler", ["ecar"], {}),
            )
        ]
        graph.events.update({
            "dns": NormalizedEvent("dns", "dns.log", 1, "zeek_dns", event_type="zeek:dns"),
            "flow": NormalizedEvent("flow", "conn.log", 1, "zeek_conn", event_type="zeek:conn"),
        })
        selected = select_stratified_clusters(graph, max_clusters=6)
        self.assertEqual([c.cluster_id for c in selected[2:4]], ["mixed", "flow"])

    def test_ransomware_unknown_extensions_require_distinct_user_data_writes(self) -> None:
        for writer, path, event_type, count, distinct, expected in (
            ("/tmp/writer", "/home/user/doc-{i}.nextx", "eCAR:FILE:WRITE", 10, True, 0.88),
            ("/tmp/writer", "/home/user/doc-{i}.nextx", "eCAR:FILE:WRITE", 9, True, None),
            ("/tmp/writer", "/home/user/doc-{i}.nextx", "eCAR:FILE:WRITE", 10, False, None),
            ("/tmp/writer", "/home/user/doc-{i}.nextx", "eCAR:FILE:DELETE", 10, True, None),
            ("/usr/bin/make", "/home/user/doc-{i}.nextx", "eCAR:FILE:RENAME", 10, True, None),
            ("/tmp/writer", "/var/cache/doc-{i}.nextx", "eCAR:FILE:RENAME", 10, True, None),
            ("/tmp/writer", "/home/user/doc-{i}.wasm", "eCAR:FILE:CREATE", 10, True, None),
            ("/usr/bin/python3", "/home/user/doc-{i}.locked", "eCAR:FILE:RENAME", 6, True, 0.90),
        ):
            with self.subTest(writer=writer, path=path, event_type=event_type, count=count, distinct=distinct):
                detector = RansomwareFileBurstDetector()
                valid = {f"file-{i}" for i in range(count)}
                for i in range(count):
                    detector.observe(NormalizedEvent(
                        f"file-{i}", "ecar.json", i + 1, "ecar", host="workstation", pid="42",
                        timestamp=1_700_000_000 + i, event_type=event_type, image_path=writer,
                        target_path=path.format(i=i if distinct else 0),
                    ))
                hits = detector.finalize(valid)
                self.assertEqual([h.score for h in hits], [expected] * 3 if expected is not None else [])
                self.assertTrue(all(h.rule_id == "IMPACT_RANSOMWARE_BURST" for h in hits))

    def test_concrete_execution_takes_priority_in_the_grounded_tactic_pool(self) -> None:
        routine = NormalizedEvent("routine", "ecar.json", 1, "ecar", event_type="eCAR:PROCESS:CREATE",
                                  image_path="/usr/bin/maintenance")
        script = replace(routine, physical_id="script", image_path="/bin/bash")
        hits = {"missing": [CandidateHit("missing", "test", "EXEC", 0.90, ("TA0002",), "missing record")]}
        self.assertNotIn("TA0002", _classify_event_tactics(routine, is_multi_host=False))
        options = {"events_by_id": {"routine": routine, "script": script}, "rule_hits_by_id": hits}
        confirmed = ["routine", "script", "script", "missing"]
        self.assertEqual(build_semantic_ta_pool(confirmed, **options)["TA0002"], ["script"])
        self.assertEqual(
            build_semantic_ta_pool(confirmed, novel_image_ids={"routine", "missing"}, **options)["TA0002"],
            ["routine", "script"],
        )

    def test_tactic_heuristics_ignore_generic_discovery_and_single_login_failures(self) -> None:
        proc = NormalizedEvent("proc", "history", 1, "bash_history", event_type="bash_history")
        for command in ("find / -name report", "find . -type f", "dir /s", "tree /home"):
            with self.subTest(command=command):
                self.assertNotIn("TA0007", _classify_event_tactics(replace(proc, command_line=command), is_multi_host=False))
        for event in (
            NormalizedEvent("win", "security.xml", 1, "win_security", event_type="WinSec:4625"),
            NormalizedEvent("ssh", "auth.log", 1, "syslog", action="sshd", extra={"auth_outcome": "failed"}),
        ):
            self.assertNotIn("TA0006", _classify_event_tactics(event, is_multi_host=False))

    def test_tactic_lateral_indicators_distinguish_admin_activity_from_generic_smb_rpc(self) -> None:
        share = NormalizedEvent("share", "security.xml", 1, "win_security", event_type="WinSec:5140")
        rpc = NormalizedEvent("rpc", "dce_rpc.log", 1, "zeek_dce_rpc", event_type="zeek:dce_rpc")
        self.assertIn("TA0008", _classify_event_tactics(replace(share, extra={"ShareName": r"\\server\IPC$"}), is_multi_host=False))
        self.assertNotIn("TA0008", _classify_event_tactics(replace(share, extra={"ShareName": r"\\server\Documents"}), is_multi_host=True))
        for endpoint, operation, expected in (
            ("svcctl", "CreateServiceW", True), ("atsvc", "NetrJobAdd", True),
            ("winreg", "BaseRegSetValue", True), ("winreg", "BaseRegQueryValue", False),
            ("svcctl", "QueryServiceStatus", False),
        ):
            with self.subTest(endpoint=endpoint, operation=operation):
                event = replace(rpc, extra={"endpoint": endpoint, "operation": operation})
                self.assertEqual("TA0008" in _classify_event_tactics(event, is_multi_host=not expected), expected)

    def test_external_smtp_and_http_upload_require_concrete_network_evidence(self) -> None:
        smtp = NormalizedEvent("mail", "smtp.log", 1, "zeek_smtp", src_ip="10.0.0.1")
        self.assertNotIn("TA0001", _classify_event_tactics(smtp, is_multi_host=False))
        self.assertIn("TA0001", _classify_event_tactics(replace(smtp, src_ip="192.0.2.11"), is_multi_host=False))
        http = NormalizedEvent("http", "http.log", 1, "zeek_http", action="POST", dst_ip="192.0.2.20")
        for size, expected in ((499_999, False), (500_000, True)):
            with self.subTest(size=size):
                event = replace(http, extra={"request_body_len": size})
                tactics = _classify_event_tactics(event, is_multi_host=False)
                self.assertEqual("TA0010" in tactics, expected)
                self.assertEqual("TA0011" in tactics, not expected)
                self.assertEqual(any(h.rule_id == "EXFIL_HTTP_POST_UPLOAD" for h in evaluate_universal_rules(event)), expected)

    def test_firewall_rule_edits_are_suppressible_without_downgrading_firewall_disable(self) -> None:
        proc = NormalizedEvent("netsh", "sysmon.xml", 1, "sysmon", event_type="Sysmon:1")
        edit = replace(proc, command_line="netsh advfirewall firewall add rule name=example")
        disable = replace(proc, command_line="netsh advfirewall set allprofiles state off")
        self.assertEqual([h.rule_id for h in evaluate_universal_rules(edit) if "TA0112" in h.tactics], ["IMPAIR_FIREWALL_RULE_CHANGE"])
        self.assertEqual([h.rule_id for h in evaluate_universal_rules(disable) if "TA0112" in h.tactics], ["IMPAIR_DEFENSES_OR_LOGGING"])
        self.assertIn("IMPAIR_FIREWALL_RULE_CHANGE", BG_SUPPRESSIBLE_RULES)


class TestV23Simulator(unittest.TestCase):
    def test_tagged_single_model_log_projects_three_observed_scenarios_to_21_at_panel_rates(self) -> None:
        panels = {"ta_specialist": 5, "adjudicator": 3, "triage": 4, "challenge": 1}
        lines = [
            f"LLM ok: scen=case-{case} role={role} model=deepseek-v4.1-flash-1017 effort=none pt=1000 ct=200 dt=1s"
            for case in range(3) for role, slots in panels.items() for _ in range(slots)
        ]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "local.log"
            path.write_text("\n".join(lines), encoding="utf-8")
            report = simulate_log_to_five_model_platform([path], num_scenarios=21, mode="stress21")
        self.assertEqual((report["scenarios_observed"], report["target_scenarios"]), (3, 21))
        self.assertAlmostEqual(report["local_cost_cny"], 0.1404)
        self.assertAlmostEqual(report["simulated_5model_cost_cny"], 0.2516)
        self.assertAlmostEqual(report["projected_21_scenarios_cny"], 1.7611)
        self.assertAlmostEqual(report["projected_21_scenarios_buffered_cny"], 1.9019)
        self.assertEqual(report["projected_21_completion_tokens"], 54_600)
        self.assertEqual(report["simulated_5model_calls"], {DS: 18, GLM: 9, "hy4": 6, HYF: 3, GLMF: 3})
        self.assertEqual(report["per_role_sim_cost_cny"], {
            "ta_specialist": 0.102, "adjudicator": 0.0804, "triage": 0.0284, "challenge": 0.0408,
        })
        replay = report["stateful_stress21"]
        self.assertEqual(replay["model_calls"], {DS: 126, GLM: 63, "hy4": 42, HYF: 21, GLMF: 21})
        self.assertTrue(report["safe_for_b_board"])

    def test_replay_safety_requires_wall_time_budget_and_zero_skips(self) -> None:
        base = ReplayCall("investigator", DS, "low", 1000, 100, 1.0, 0.0028, estimated_prompt_tokens=1000)
        for trace, seconds, skips, safe in (
            (replace(base, duration_s=3300.0), 3300.0, 0, True),
            (replace(base, duration_s=3300.001), 3300.001, 0, False),
            (replace(base, estimated_prompt_tokens=10_000_000), 1.0, 1, False),
            (replace(base, prompt_tokens=8_650_000), 1.0, 0, True),  # Buffered cost ¥18.684864 fits ¥18.80.
            (replace(base, prompt_tokens=8_750_000), 1.0, 0, False),
        ):
            with self.subTest(seconds=seconds, skips=skips, prompt_tokens=trace.prompt_tokens):
                result = _replay_21_scenarios([[trace]])
                self.assertEqual(result["projected_wall_seconds"], seconds)
                self.assertEqual(result["budget_skips"], skips)
                self.assertEqual(result["safe_for_b_board"], safe)

    def test_headline_safety_uses_requested_replay_wall_time_and_skips(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "unsafe.log"
            for fields, check in (
                ("dt=600s", "projected_wall_seconds"),
                ("dt=1s est_pt=10000000", "budget_skips"),
            ):
                with self.subTest(check=check):
                    path.write_text(f"LLM ok: scen=case role=investigator model={DS} effort=low pt=20 ct=10 {fields}\n", encoding="utf-8")
                    report = simulate_log_to_five_model_platform([path], num_scenarios=21, mode="stress21")
                    self.assertLess(report["projected_21_scenarios_buffered_cny"], report["b_board_effective_limit_cny"])
                    self.assertGreater(report[check], 3300.0 if check == "projected_wall_seconds" else 0)
                    self.assertFalse(report["safe_for_b_board"])

    def test_replay_includes_billed_errors_in_projected_spend(self) -> None:
        prefix = f"LLM error: scen=case role=investigator model={DS} effort=low dt=1s"
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "partial.log"
            path.write_text(
                f"{prefix} pt=200 ct=250 cost=0.0024 err=IncompleteRead\n{prefix} pt=0 ct=0 cost=0 err=HTTP 503\n",
                encoding="utf-8",
            )
            report = simulate_log_to_five_model_platform([path], num_scenarios=21, mode="stress21")
        self.assertAlmostEqual(report["projected_21_scenarios_cny"], 0.0504)
        self.assertAlmostEqual(report["stateful_stress21"]["projected_cny"], 0.0504)

    def test_explicit_scenario_overrides_interleaved_headers_and_supports_legacy(self) -> None:
        ok = "LLM ok: role=triage model=hy4 effort=low pt=10 ct=10 r_chars=0 c_chars=4 dt=1.0s cost=0.000240"
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "run.log"
            path.write_text("\n".join([
                "12:00:00 [INFO] aptagent.app.runner: [1/3] scenario=Legacy budget=0.9000 CNY",
                "12:00:01 [INFO] aptagent.llm: " + ok + " scen=Case.A",
                "12:00:02 [INFO] aptagent.llm: " + ok + ' scen="Case B"',
                "12:00:03 [WARNING] aptagent.llm: LLM timeout: scen=Case.A role=triage model=hy4 effort=low pt=10 ct=20 dt=2.0s cost=0.000420 err=read",
                "12:00:04 [INFO] aptagent.llm: " + ok + " scen=-",
                "12:00:05 [INFO] aptagent.llm: " + ok,
                "12:00:06 [WARNING] aptagent.llm: LLM call timed out (role=triage, model=hy4, charged=0.001, err=read)",
            ]))
            flat, scenarios = _extract_scenario_traces([path])
            self.assertEqual({k: len(v) for k, v in scenarios.items()}, {"Case.A": 2, "Case B": 1, "-": 1, "Legacy": 2})
            self.assertTrue(flat[2].is_timeout)
            self.assertEqual((flat[2].prompt_tokens, flat[2].completion_tokens), (10, 20))
            report = simulate_log_to_five_model_platform([path], num_scenarios=4)
        self.assertAlmostEqual(report["per_scenario"]["Case.A"]["local_cost_cny"], 0.00066)
        self.assertEqual(report["per_scenario"]["Case.A"]["completion_tokens"], 30)

    def test_replay_admits_next_scenario_on_first_completion_not_submission_order(self) -> None:
        slow = ReplayCall("investigator", DS, "low", 20_000, 500, 30, 0.044)
        quick = replace(slow, duration_s=5)
        medium = replace(slow, duration_s=10)
        result = _replay_21_scenarios([[slow], [quick], [medium]], workers=2)
        self.assertEqual(result["total_calls"], 3)
        self.assertEqual(result["peak_concurrent_scenarios"], 2)
        self.assertEqual(result["projected_wall_seconds"], 30.0)
        cases = result["per_scenario"]
        self.assertEqual(cases["sim_s00"]["started_s"], cases["sim_s01"]["started_s"])
        self.assertEqual(cases["sim_s02"]["started_s"], cases["sim_s01"]["finished_s"])
        self.assertLess(cases["sim_s02"]["finished_s"], cases["sim_s00"]["finished_s"])
        self.assertTrue(all(case["spent_cny"] <= case["budget_cny"] for case in cases.values()))

    def test_queued_request_delays_its_dependent_call_without_starving_it(self) -> None:
        one = ReplayCall("investigator", DS, "low", 123, 10, 5, 0.000326)
        slow = replace(one, duration_s=10)
        result = _replay_21_scenarios(
            [[slow], [one, one]], workers=2, per_scenario_budget=0.0055, max_inflight_requests=1,
        )
        self.assertEqual(result["total_calls"], 3)
        self.assertEqual(result["budget_skips"], 0)
        self.assertEqual(result["peak_inflight_requests"], 1)
        self.assertEqual(result["projected_wall_seconds"], 20.0)


if __name__ == "__main__":
    unittest.main()
