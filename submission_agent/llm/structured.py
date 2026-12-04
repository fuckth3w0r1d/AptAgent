from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from submission_agent.schema import normalize_alias_token, normalize_cluster_id
from submission_agent.validation import TACTIC_RE, VALID_ATTACK_V19_TACTICS

_VERDICT_ATTACK = frozenset({"attack", "malicious", "compromised", "intrusion", "true_positive"})
_VERDICT_BENIGN = frozenset({"benign", "clean", "no_attack", "false_positive", "normal"})
_GROUP_ID_RE = re.compile(r"\bG\d+\b", re.IGNORECASE)


def normalize_verdict(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if text in _VERDICT_ATTACK:
        return "attack"
    if text in _VERDICT_BENIGN:
        return "benign"
    return text


def _normalize_cluster_tokens(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [cid for item in raw if (cid := normalize_cluster_id(item))]


def _normalize_alias_tokens(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [alias for item in raw if (alias := normalize_alias_token(item))]


def _normalize_group_ids(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        m = _GROUP_ID_RE.search(str(item or ""))
        if m:
            gid = m.group(0).upper()
            if gid not in seen:
                seen.add(gid)
                out.append(gid)
    return out


@dataclass(slots=True)
class SchemaValidationResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    normalized: dict[str, Any] = field(default_factory=dict)


def validate_role_output(
    role: str,
    data: Any,
    *,
    valid_clusters: set[str] | None = None,
    valid_aliases: set[str] | None = None,
) -> SchemaValidationResult:
    if not isinstance(data, dict) or not data:
        return SchemaValidationResult(ok=False, errors=["Response must be a non-empty JSON object."])

    role_low = role.strip().lower()
    errors: list[str] = []
    norm = dict(data)

    if role_low == "triage":
        v = normalize_verdict(data.get("verdict"))
        if v not in {"attack", "benign"}:
            errors.append('Field "verdict" must be "attack" or "benign".')
        else:
            norm["verdict"] = v
            if v == "attack":
                conf = _normalize_cluster_tokens(data.get("confirmed_clusters") or data.get("selected_clusters"))
                susp = _normalize_cluster_tokens(data.get("suspect_clusters") or data.get("borderline_clusters"))
                if valid_clusters is not None:
                    conf = [c for c in conf if c in valid_clusters]
                    susp = [c for c in susp if c in valid_clusters]
                if not conf and not susp:
                    errors.append('verdict="attack" requires at least one valid visible cluster in confirmed_clusters or suspect_clusters.')
                norm["confirmed_clusters"] = conf
                norm["suspect_clusters"] = susp
        return SchemaValidationResult(ok=not errors, errors=errors, normalized=norm)

    if role_low in {"investigator", "adjudicator", "blindspot_audit"}:
        action = str(data.get("action") or "").strip().lower()
        verdict = normalize_verdict(data.get("verdict"))
        calls = data.get("calls")
        if not action:
            if isinstance(calls, list) and calls:
                action = "query"
            elif verdict in {"attack", "benign"}:
                action = "finalize"
        norm["action"] = action
        if action == "query":
            if not isinstance(calls, list) or not calls:
                errors.append('action="query" requires a non-empty "calls" list.')
            else:
                for idx, call in enumerate(calls):
                    if not isinstance(call, dict) or not str(call.get("tool") or call.get("name") or "").strip():
                        errors.append(f"calls[{idx}] must be an object containing a non-empty tool name.")
        elif action in {"finalize", "verdict"}:
            norm["action"] = "finalize"
            if verdict not in {"attack", "benign"}:
                errors.append('action="finalize" requires verdict strictly set to "attack" or "benign".')
            else:
                norm["verdict"] = verdict
                if verdict == "attack":
                    cids = _normalize_cluster_tokens(data.get("confirmed_clusters") or data.get("selected_clusters"))
                    eids = _normalize_alias_tokens(
                        data.get("include_event_aliases")
                        or data.get("core_event_aliases")
                        or data.get("evidence_aliases")
                    )
                    if valid_clusters is not None:
                        cids = [c for c in cids if c in valid_clusters]
                    if valid_aliases is not None:
                        eids = [e for e in eids if e in valid_aliases]
                    if not cids and not eids:
                        errors.append('verdict="attack" requires at least one valid cluster ID or registered E# event alias.')
                if "exclude_group_ids" in data:
                    norm["exclude_group_ids"] = _normalize_group_ids(data.get("exclude_group_ids"))
        else:
            errors.append('Field "action" must be "query" or "finalize".')
        return SchemaValidationResult(ok=not errors, errors=errors, normalized=norm)

    if role_low in {"verifier", "challenge"}:
        verdict = normalize_verdict(data.get("verdict"))
        if verdict not in {"attack", "benign"}:
            errors.append('Field "verdict" must be "attack" or "benign".')
        else:
            norm["verdict"] = verdict
            if verdict == "attack":
                cids = _normalize_cluster_tokens(data.get("confirmed_clusters"))
                if valid_clusters is not None:
                    cids = [c for c in cids if c in valid_clusters]
                eids = _normalize_alias_tokens(data.get("include_event_aliases") or data.get("core_event_aliases"))
                if valid_aliases is not None:
                    eids = [e for e in eids if e in valid_aliases]
                if valid_clusters and not cids and not eids:
                    errors.append('verdict="attack" requires at least one grounded cluster ID from proposed clusters or a registered E# alias.')
        return SchemaValidationResult(ok=not errors, errors=errors, normalized=norm)

    if role_low == "precision_refiner":
        raw_gids = data.get("exclude_group_ids")
        if raw_gids is not None and not isinstance(raw_gids, list):
            errors.append('Field "exclude_group_ids" must be a list of G# group IDs.')
        else:
            norm["exclude_group_ids"] = _normalize_group_ids(raw_gids)
        return SchemaValidationResult(ok=not errors, errors=errors, normalized=norm)

    if role_low == "ta_specialist":
        raw_tas = data.get("tactics")
        if not isinstance(raw_tas, (list, dict)):
            errors.append('Field "tactics" must be a list of tactic objects.')
        elif isinstance(raw_tas, list):
            for idx, item in enumerate(raw_tas):
                if not isinstance(item, dict):
                    errors.append(f"tactics[{idx}] must be an object.")
                    continue
                ta = str(item.get("ta") or item.get("tactic") or "").strip().upper()
                if not TACTIC_RE.fullmatch(ta) or ta not in VALID_ATTACK_V19_TACTICS:
                    errors.append(f"tactics[{idx}].ta={ta!r} is not a valid ATT&CK v19 tactic ID.")
        return SchemaValidationResult(ok=not errors, errors=errors, normalized=norm)

    return SchemaValidationResult(ok=True, normalized=norm)


def format_repair_instruction(role: str, errors: list[str]) -> str:
    joined = " ".join(errors[:3])
    return (
        f"Schema validation failed for {role}: {joined} "
        "Return ONLY a single valid JSON object matching the required schema, "
        "with no markdown fences, commentary, or trailing commas."
    )
