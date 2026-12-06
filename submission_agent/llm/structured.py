from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from submission_agent.schema import normalize_cluster_id
from submission_agent.validation import TACTIC_RE, VALID_ATTACK_V19_TACTICS

_VERDICT_ATTACK = frozenset({"attack", "malicious", "compromised", "intrusion", "true_positive"})
_VERDICT_BENIGN = frozenset({"benign", "clean", "no_attack", "false_positive", "normal"})
_CLUSTER_FIND_RE = re.compile(r"\bC0*(\d+)\b", re.IGNORECASE)
_ALIAS_SINGLE_RE = re.compile(r"^\s*\[?\s*E0*(\d+)\s*\]?\s*$", re.IGNORECASE)
_TA_EXTRACT_RE = re.compile(r"\b(TA\d{4})\b", re.IGNORECASE)


def normalize_verdict(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if text in _VERDICT_ATTACK:
        return "attack"
    if text in _VERDICT_BENIGN:
        return "benign"
    return text


def _normalize_cluster_tokens(raw: Any) -> list[str]:
    if isinstance(raw, str):
        items: list[Any] = [raw]
    elif isinstance(raw, list):
        items = raw
    else:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        s = str(item or "").strip()
        if not s:
            continue
        matches = list(_CLUSTER_FIND_RE.finditer(s))
        if matches:
            for m in matches:
                cid = f"C{int(m.group(1)):03d}"
                if cid not in seen:
                    seen.add(cid)
                    out.append(cid)
            continue
        for part in re.split(r"[,;]+", s):
            cid = normalize_cluster_id(part)
            if cid and cid not in seen:
                seen.add(cid)
                out.append(cid)
    return out


def _normalize_alias_tokens(raw: Any) -> list[str]:
    if isinstance(raw, str):
        items: list[Any] = [raw]
    elif isinstance(raw, list):
        items = raw
    else:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        s = str(item or "").strip()
        if not s:
            continue
        m_single = _ALIAS_SINGLE_RE.fullmatch(s)
        if m_single:
            tok = f"E{int(m_single.group(1))}"
            if tok not in seen:
                seen.add(tok)
                out.append(tok)
            continue
        alias_hits: list[str] = []
        for part in re.split(r"[,;\s]+", s):
            m_part = _ALIAS_SINGLE_RE.fullmatch(part)
            if m_part:
                alias_hits.append(f"E{int(m_part.group(1))}")
        if alias_hits:
            for tok in alias_hits:
                if tok not in seen:
                    seen.add(tok)
                    out.append(tok)
            continue
        for part in re.split(r"[,;]+", s):
            p = part.strip()
            if p and p not in seen:
                seen.add(p)
                out.append(p)
    return out


def _extract_valid_tactic_id(raw: Any) -> str:
    text = str(raw or "").strip().upper()
    if not text:
        return ""
    if TACTIC_RE.fullmatch(text):
        return text if text in VALID_ATTACK_V19_TACTICS else ""
    m = _TA_EXTRACT_RE.search(text)
    if m:
        ta = m.group(1).upper()
        if ta in VALID_ATTACK_V19_TACTICS:
            return ta
    return ""


def _clamp_confidence(raw: Any, default: float = 0.8) -> float:
    if isinstance(raw, bool):
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return default
    if val != val:
        return default
    return max(0.0, min(1.0, val))


def _extract_raw_evidence(item: dict[str, Any]) -> Any:
    for key in ("evidence_aliases", "evidence_ids", "evidence", "aliases"):
        if item.get(key) is not None:
            return item.get(key)
    return None


def _normalize_draft_tactics(
    raw: Any,
    *,
    valid_aliases: set[str] | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    by_ta: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        ta = _extract_valid_tactic_id(item.get("ta") or item.get("tactic"))
        if not ta:
            continue
        raw_ev = _extract_raw_evidence(item)
        ev_list = _normalize_alias_tokens(raw_ev)
        if valid_aliases is not None:
            ev_list = [a for a in ev_list if a in valid_aliases]
        conf = _clamp_confidence(item.get("confidence", 0.75), default=0.75)
        existing = by_ta.get(ta)
        if existing is None:
            by_ta[ta] = {"ta": ta, "evidence": ev_list, "confidence": conf}
            order.append(ta)
        else:
            seen_ev = set(existing["evidence"])
            for alias in ev_list:
                if alias not in seen_ev:
                    seen_ev.add(alias)
                    existing["evidence"].append(alias)
            if conf > existing["confidence"]:
                existing["confidence"] = conf
    return [by_ta[ta] for ta in order]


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

    if role_low == "challenge":
        action = str(data.get("action") or "").strip().lower()
        v = normalize_verdict(data.get("verdict"))
        if action and action not in {"challenge", "verdict", "finalize"}:
            errors.append('Field "action" must be "challenge".')
        else:
            norm["action"] = "challenge"
        if v not in {"attack", "benign"}:
            errors.append('Field "verdict" must be "attack" or "benign".')
        else:
            norm["verdict"] = v
        conf_c = _normalize_cluster_tokens(data.get("confirmed_clusters") or data.get("selected_clusters"))
        if valid_clusters is not None:
            conf_c = [c for c in conf_c if c in valid_clusters]
        norm["confirmed_clusters"] = conf_c
        excl_e = _normalize_alias_tokens(data.get("exclude_event_aliases"))
        if valid_aliases is not None:
            excl_e = [e for e in excl_e if e in valid_aliases]
        norm["exclude_event_aliases"] = excl_e
        raw_obj = data.get("objections")
        if isinstance(raw_obj, str):
            objs = [raw_obj.strip()] if raw_obj.strip() else []
        elif isinstance(raw_obj, list):
            objs = [str(x).strip() for x in raw_obj if str(x).strip()]
        else:
            objs = []
        norm["objections"] = objs[:5]
        norm["confidence"] = _clamp_confidence(data.get("confidence", 0.8), default=0.8)
        return SchemaValidationResult(ok=not errors, errors=errors, normalized=norm)

    if role_low in {"investigator", "adjudicator", "blindspot_audit"}:
        action = str(data.get("action") or "").strip().lower()
        verdict = normalize_verdict(data.get("verdict"))
        calls = data.get("calls")
        expected_action = "verdict" if role_low == "adjudicator" else "finalize"
        if not action:
            if isinstance(calls, list) and calls:
                action = "query"
            elif verdict in {"attack", "benign"}:
                action = expected_action
        norm["action"] = action
        if action == "query":
            if role_low == "adjudicator":
                errors.append(
                    'adjudicator cannot use action="query"; must return action="verdict" with verdict="attack" or "benign".'
                )
            elif not isinstance(calls, list) or not calls:
                errors.append('action="query" requires a non-empty "calls" list.')
            else:
                for idx, call in enumerate(calls):
                    if not isinstance(call, dict) or not str(call.get("tool") or call.get("name") or "").strip():
                        errors.append(f"calls[{idx}] must be an object containing a non-empty tool name.")
        elif action in {"finalize", "verdict"}:
            norm["action"] = expected_action
            if verdict not in {"attack", "benign"}:
                errors.append(
                    f'action="{expected_action}" requires verdict strictly set to "attack" or "benign".'
                )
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
                    allow_empty_attack = (
                        role_low == "adjudicator"
                        and valid_clusters is not None
                        and len(valid_clusters) == 0
                    )
                    if role_low == "adjudicator":
                        if not allow_empty_attack and not cids:
                            errors.append(
                                'verdict="attack" requires at least one valid cluster ID in confirmed_clusters or selected_clusters.'
                            )
                    elif not cids and not eids:
                        errors.append('verdict="attack" requires at least one valid cluster ID or registered E# event alias.')
                    norm["confirmed_clusters"] = cids
                    norm["include_event_aliases"] = eids
                if role_low == "adjudicator":
                    norm["confidence"] = _clamp_confidence(data.get("confidence"), default=0.70)
                if "exclude_event_aliases" in data:
                    excl_e = _normalize_alias_tokens(data.get("exclude_event_aliases"))
                    if valid_aliases is not None:
                        excl_e = [e for e in excl_e if e in valid_aliases]
                    norm["exclude_event_aliases"] = excl_e
                if role_low == "investigator":
                    norm["draft_tactics"] = _normalize_draft_tactics(
                        data.get("draft_tactics"),
                        valid_aliases=valid_aliases,
                    )
        else:
            errors.append(
                'Field "action" must be "verdict".'
                if role_low == "adjudicator"
                else 'Field "action" must be "query" or "finalize".'
            )
        return SchemaValidationResult(ok=not errors, errors=errors, normalized=norm)

    if role_low == "ta_specialist":
        raw_tas = data.get("tactics")
        if not isinstance(raw_tas, (list, dict)):
            errors.append('Field "tactics" must be a list of tactic objects.')
        elif isinstance(raw_tas, list):
            cleaned_list: list[dict[str, Any]] = []
            for item in raw_tas:
                if not isinstance(item, dict):
                    continue
                ta = _extract_valid_tactic_id(item.get("ta") or item.get("tactic"))
                if not ta:
                    continue
                raw_ev = _extract_raw_evidence(item)
                ev_list = _normalize_alias_tokens(raw_ev)
                if valid_aliases is not None:
                    ev_list = [a for a in ev_list if a in valid_aliases]
                if not ev_list:
                    continue
                cleaned_item = dict(item)
                cleaned_item["ta"] = ta
                cleaned_item["evidence_aliases"] = ev_list
                cleaned_item["confidence"] = _clamp_confidence(item.get("confidence"), default=0.70)
                cleaned_list.append(cleaned_item)
            if not cleaned_list:
                errors.append(
                    'Field "tactics" must contain at least one valid ATT&CK v19 tactic object with valid evidence_aliases.'
                )
            else:
                norm["tactics"] = cleaned_list
        elif not raw_tas:
            errors.append('Field "tactics" dict must be non-empty.')
        else:
            cleaned_from_dict: list[dict[str, Any]] = []
            for raw_ta, raw_val in raw_tas.items():
                ta = _extract_valid_tactic_id(raw_ta)
                if not ta:
                    continue
                if isinstance(raw_val, dict):
                    raw_ev = _extract_raw_evidence(raw_val)
                    ev_list = _normalize_alias_tokens(raw_ev)
                    if valid_aliases is not None:
                        ev_list = [a for a in ev_list if a in valid_aliases]
                    if not ev_list:
                        continue
                    entry = dict(raw_val)
                    entry["ta"] = ta
                    entry["evidence_aliases"] = ev_list
                    entry["confidence"] = _clamp_confidence(raw_val.get("confidence"), default=0.70)
                    cleaned_from_dict.append(entry)
                elif isinstance(raw_val, (list, str)):
                    ev_list = _normalize_alias_tokens(raw_val)
                    if valid_aliases is not None:
                        ev_list = [a for a in ev_list if a in valid_aliases]
                    if not ev_list:
                        continue
                    cleaned_from_dict.append(
                        {
                            "ta": ta,
                            "confidence": 0.70,
                            "evidence_aliases": ev_list,
                        }
                    )
            if not cleaned_from_dict:
                errors.append('Field "tactics" dict must contain at least one valid ATT&CK v19 tactic with evidence aliases.')
            else:
                norm["tactics"] = cleaned_from_dict
        return SchemaValidationResult(ok=not errors, errors=errors, normalized=norm)

    return SchemaValidationResult(ok=True, normalized=norm)


def format_repair_instruction(role: str, errors: list[str]) -> str:
    joined = " ".join(errors[:3])
    return (
        f"Schema validation failed for {role}: {joined} "
        "Return ONLY a single valid JSON object matching the required schema, "
        "with no markdown fences, commentary, or trailing commas."
    )
