from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any


def parse_openai_models(raw_value: str | None) -> list[str]:
    raw = (raw_value or "").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        parsed = raw
    if isinstance(parsed, list):
        return [str(item).strip() for item in parsed if str(item).strip()]
    if isinstance(parsed, str) and parsed.strip():
        return [parsed.strip()]
    return []


@dataclass(slots=True)
class RuntimeEnv:
    answer_path: str
    data_path: str
    openai_base_url: str
    openai_api_key: str
    openai_models: list[str]

    @classmethod
    def from_environ(cls, environ: dict[str, str] | None = None) -> RuntimeEnv:
        env = environ if environ is not None else os.environ
        return cls(
            answer_path=env.get("ANSWER_PATH", "").strip(),
            data_path=env.get("DATA_PATH", "").strip(),
            openai_base_url=env.get("OPENAI_BASE_URL", "").strip(),
            openai_api_key=env.get("OPENAI_API_KEY", "").strip(),
            openai_models=parse_openai_models(env.get("OPENAI_MODEL", "[]")),
        )

    @property
    def llm_configured(self) -> bool:
        return bool(self.openai_base_url and self.openai_api_key and self.openai_models)


@dataclass(frozen=True, slots=True)
class LLMRoleConfig:
    role: str
    models: list[str]
    reasoning_effort: str
    model_reasoning_effort: dict[str, str]
    max_tokens: int
    temperature: float | None
    max_events_in_prompt: int
    routine_models: list[str] = field(default_factory=list)
    routine_max_tokens: int | None = None


@dataclass(slots=True)
class PipelineConfig:
    profile_name: str = "default"
    analyzer: str = "novelty_cluster"
    enable_llm: bool = True
    max_budget_cny: float = 3.0
    per_scenario_budget_cny: float = 0.90
    total_time_limit_seconds: float = 3450.0
    detectors: dict[str, Any] = field(default_factory=dict)
    correlator: dict[str, Any] = field(default_factory=dict)
    harness: dict[str, Any] = field(default_factory=dict)
    llm: dict[str, Any] = field(default_factory=dict)
    output: dict[str, Any] = field(default_factory=dict)
    auto_scale_budget_by_scenarios: bool = False
    a_board_budget_cny: float = 3.0
    b_board_budget_cny: float = 20.0
    budget_from_env: bool = False

    @classmethod
    def load(
        cls,
        *,
        profile: str | None = None,
        config_path: Path | None = None,
        patch_paths: list[Path] | None = None,
        environ: dict[str, str] | None = None,
    ) -> PipelineConfig:
        env = environ if environ is not None else os.environ
        base_dir = cls._resolve_config_dir(env)

        merged: dict[str, Any] = {}
        default_file = base_dir / "default.json"
        if default_file.is_file():
            merged.update(json.loads(default_file.read_text(encoding="utf-8")))

        selected_profile = profile or env.get("AGENT_PROFILE", "").strip()
        if selected_profile and selected_profile != "default":
            profile_file = base_dir / "profiles" / f"{selected_profile}.json"
            if not profile_file.is_file():
                raise FileNotFoundError(f"Profile config not found: {profile_file}")
            override = json.loads(profile_file.read_text(encoding="utf-8"))
            merged = _deep_merge(merged, override)

        explicit_path = config_path or (
            Path(env["AGENT_CONFIG_PATH"]) if env.get("AGENT_CONFIG_PATH", "").strip() else None
        )
        if explicit_path is not None:
            override = json.loads(explicit_path.read_text(encoding="utf-8"))
            merged = _deep_merge(merged, override)

        all_patches: list[Path] = []
        env_patches = env.get("AGENT_CONFIG_PATCHES", "").strip()
        if env_patches:
            all_patches.extend(Path(p.strip()) for p in env_patches.split(",") if p.strip())
        if patch_paths:
            all_patches.extend(patch_paths)
        for ppath in all_patches:
            override = json.loads(ppath.read_text(encoding="utf-8"))
            merged = _deep_merge(merged, override)

        if env.get("AGENT_ENABLE_LLM", "").strip():
            merged["enable_llm"] = env["AGENT_ENABLE_LLM"].strip().lower() in {
                "1",
                "true",
                "yes",
                "on",
            }
        if env.get("AGENT_BUDGET_CNY", "").strip():
            merged["max_budget_cny"] = float(env["AGENT_BUDGET_CNY"])
        if env.get("AGENT_TIME_LIMIT_SECONDS", "").strip():
            merged["total_time_limit_seconds"] = float(env["AGENT_TIME_LIMIT_SECONDS"])

        return cls(
            profile_name=str(merged.get("profile_name", selected_profile or "default")),
            analyzer=str(merged.get("analyzer", "novelty_cluster")),
            enable_llm=bool(merged.get("enable_llm", True)),
            max_budget_cny=float(merged.get("max_budget_cny", 3.0)),
            per_scenario_budget_cny=float(merged.get("per_scenario_budget_cny", 0.90)),
            total_time_limit_seconds=float(merged.get("total_time_limit_seconds", 3450.0)),
            auto_scale_budget_by_scenarios=bool(merged.get("auto_scale_budget_by_scenarios", False)),
            a_board_budget_cny=float(merged.get("a_board_budget_cny", 3.0)),
            b_board_budget_cny=float(merged.get("b_board_budget_cny", 20.0)),
            budget_from_env=bool(env.get("AGENT_BUDGET_CNY", "").strip()),
            detectors=dict(merged.get("detectors", {})),
            correlator=dict(merged.get("correlator", {})),
            harness=dict(merged.get("harness", {})),
            llm=dict(merged.get("llm", {})),
            output=dict(merged.get("output", {})),
        )

    def for_scenario_count(self, count: int) -> PipelineConfig:
        """Resolve this run after discovery, without modifying a reusable config."""
        explicit = os.environ.get("AGENT_BUDGET_CNY", "").strip()
        total = float(explicit) if explicit else self.max_budget_cny
        per_scenario = self.per_scenario_budget_cny
        if self.enable_llm and self.auto_scale_budget_by_scenarios:
            if not explicit and not self.budget_from_env:
                total = self.a_board_budget_cny if count <= 3 else min(
                    self.b_board_budget_cny, max(self.a_board_budget_cny, round(count * .95, 2)),
                )
            per_scenario = min(per_scenario, max(0.0, total) / max(1, count))
        return replace(self, max_budget_cny=total, per_scenario_budget_cny=per_scenario)

    def resolve_llm_role(self, role: str) -> LLMRoleConfig:
        llm_cfg = self.llm
        roles = llm_cfg.get("roles")
        role_cfg = roles.get(role, {}) if isinstance(roles, dict) else {}
        if not isinstance(role_cfg, dict):
            role_cfg = {}

        global_efforts = {
            str(k).strip().lower(): str(v).strip().lower()
            for k, v in dict(llm_cfg.get("model_reasoning_effort", {})).items()
            if str(k).strip() and str(v).strip()
        }
        role_efforts = {
            str(k).strip().lower(): str(v).strip().lower()
            for k, v in dict(role_cfg.get("model_reasoning_effort", {})).items()
            if str(k).strip() and str(v).strip()
        }
        merged_efforts = {**global_efforts, **role_efforts}

        models = (
            _resolve_model_list(role_cfg)
            or _resolve_model_list(llm_cfg)
            or ["deepseek-v4.1-flash", "glm-5.3-flash", "hy4-flash"]
        )
        routine_models = (
            _resolve_model_list(role_cfg, key="routine_models")
            or _resolve_model_list(llm_cfg, key="routine_models")
            or list(models)
        )

        raw_temp = role_cfg.get("temperature", llm_cfg.get("temperature", 0.0))
        temperature = float(raw_temp) if raw_temp is not None else None

        max_tokens = int(role_cfg.get("max_tokens", llm_cfg.get("max_tokens", 3072)))
        return LLMRoleConfig(
            role=role,
            models=models,
            reasoning_effort=str(
                role_cfg.get("reasoning_effort", llm_cfg.get("reasoning_effort", "low"))
            ).strip().lower(),
            model_reasoning_effort=merged_efforts,
            max_tokens=max_tokens,
            temperature=temperature,
            max_events_in_prompt=int(
                role_cfg.get("max_events_in_prompt", llm_cfg.get("max_events_in_prompt", 120))
            ),
            routine_models=routine_models,
            routine_max_tokens=int(role_cfg.get("routine_max_tokens", max_tokens)),
        )

    @staticmethod
    def _resolve_config_dir(env: dict[str, str]) -> Path:
        configured = env.get("AGENT_CONFIG_DIR", "").strip()
        if configured:
            return Path(configured)
        return Path(__file__).resolve().parent.parent / "configs"


def _resolve_model_list(cfg: dict[str, Any], *, key: str = "models") -> list[str]:
    if isinstance(cfg.get(key), list):
        models = [str(m).strip().lower() for m in cfg[key] if str(m).strip()]
        if models:
            return models
    if key == "models":
        single = str(cfg.get("model", "")).strip().lower()
        return [single] if single else []
    return []


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result
