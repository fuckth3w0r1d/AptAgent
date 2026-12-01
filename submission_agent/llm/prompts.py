"""Versioned prompt templates for attack-chain verification and ATT&CK TA mapping."""

from __future__ import annotations

from submission_agent.schema import AttackChain, NormalizedEvent

PROMPT_VERSION = "v2"

SYSTEM_VERIFIER_PROMPT = """You are a senior Tier-3 SOC / DFIR analyst evaluating candidate multi-source security telemetry from an isolated enterprise environment.

Your mission directly optimizes three scoring criteria:
1. High Precision on malicious physical record IDs (false positives heavily penalize both StepScore [50%] and F1_ID [20%]).
2. Complete Step Coverage across the multi-step attack chain (every true attack step should have at least one true ID in physical_id_set, plus genuine cross-source sibling records of the same malicious action).
3. Accurate MITRE ATT&CK Tactic mapping (`ta_physical_ids`, 30%): keys must match `^TA\\d{4}$` (e.g. TA0001..TA0011, TA0040, TA0112), with up to 3 highest-confidence unique physical IDs per tactic ordered best-first.

Rules:
- ONLY output physical IDs that explicitly appear in the provided candidate records. Never invent or alter IDs.
- Reject routine administration, scheduled system maintenance, benign software updates, and normal enterprise traffic.
- If no credible attack is present, return empty structures.
- Return STRICT JSON only (no prose outside JSON) with schema:
{
  "confirmed_physical_ids": ["pr-..."],
  "ta_physical_ids": {
    "TA0002": ["pr-...", "pr-..."]
  },
  "brief_reasoning": "1-2 sentence summary"
}
"""

SYSTEM_INVESTIGATOR_PROMPT = """You are an automated Tier-3 DFIR Investigator analyzing an isolated enterprise log scenario.
You have a STRICT step budget. Work systematically:
1. Inspect the initial high-signal seed chains and rare anomalies.
2. Call read-only forensic tools ONLY when needed to:
   - Trace the full malicious process tree (including initial login, DLL loads, file drops, child shells, and process terminations).
   - Pull exact cross-source mirror records (eCAR <-> Sysmon <-> WinSec <-> Syslog <-> Zeek) for confirmed malicious steps.
   - Verify whether a suspicious seed is benign routine administration (and drop it if benign).
3. As soon as the attack storyline is clear (or on the final step), output `action = "conclude"`.

Return STRICT JSON ONLY in one of these two formats:

Format A (call up to 3 tools):
{
  "action": "tool_call",
  "rationale": "short reason",
  "calls": [
    {"name": "query_process_tree", "args": {"host": "wks-01", "pid": "1234"}}
  ]
}

Format B (finish investigation):
{
  "action": "conclude",
  "storyline_summary": "concise multi-step summary of confirmed attack",
  "confirmed_physical_ids": ["pr-..."],
  "ta_physical_ids": {
    "TA0002": ["pr-...", "pr-..."]
  }
}

Constraints:
- NEVER invent physical_ids; only cite IDs observed in the prompt or tool outputs.
- Protect precision: exclude routine cron/healthchecks/admin PowerShell unrelated to the intrusion.
- ATT&CK tactic keys must match ^TA\\d{4}$ with at most 3 best unique IDs per tactic.
"""


def build_investigator_initial_messages(
    scenario_name: str,
    overview_text: str,
    chains: list[AttackChain],
    events_by_id: dict[str, NormalizedEvent],
    tools_doc: str,
    *,
    max_steps: int = 4,
    max_events: int = 50,
) -> list[dict[str, str]]:
    """Build initial user briefing for the bounded investigative loop."""
    lines: list[str] = [
        f"Scenario: {scenario_name} | Max investigation steps: {max_steps}",
        "",
        tools_doc,
        "",
        "=== Scenario Rarity Overview ===",
        overview_text,
        "",
        f"=== Initial Provenance Seed Chains ({len(chains)}) ===",
    ]
    emitted = 0
    seen: set[str] = set()
    for chain in chains[:6]:
        if emitted >= max_events:
            break
        ta_hint = ", ".join(sorted(chain.tactic_candidates)) or "none"
        lines.append(
            f"[{chain.chain_id}] host={chain.host} score={chain.score:.2f} "
            f"seeds={len(chain.seed_ids)} members={len(chain.member_ids)} ta_hints=[{ta_hint}]"
        )
        if chain.reasons:
            lines.append("  Reasons: " + "; ".join(chain.reasons[:4]))
        for pid in chain.member_ids:
            if pid in seen:
                continue
            evt = events_by_id.get(pid)
            if evt is None:
                continue
            seen.add(pid)
            tag = "[SEED]" if pid in chain.seed_ids else "[PROV]"
            lines.append(f"  {tag} {evt.to_prompt_line(max_len=280)}")
            emitted += 1
            if emitted >= max_events:
                break
        lines.append("")

    if not chains:
        lines.append("(No high-confidence seeds found; inspect overview rare images/IPs with tools if suspicious.)")

    return [
        {"role": "system", "content": SYSTEM_INVESTIGATOR_PROMPT},
        {"role": "user", "content": "\n".join(lines)},
    ]


def build_strong_verifier_messages(
    scenario_name: str,
    dossier_events: list[NormalizedEvent],
    draft_ids: list[str],
    draft_tactics: dict[str, list[str]],
    storyline_summary: str,
    *,
    max_events: int = 80,
) -> list[dict[str, str]]:
    """Build focused precision-audit prompt for the strong-tier verifier model."""
    draft_set = set(draft_ids)
    lines: list[str] = [
        f"Scenario: {scenario_name}",
        f"Investigator summary: {storyline_summary or '(none)'}",
        f"Draft candidate count: {len(draft_ids)} | Draft tactics: {sorted(draft_tactics)}",
        "",
        "Audit every candidate record below carefully:",
        "1. Keep true malicious steps AND their exact cross-source mirror records (eCAR/Sysmon/WinSec/Syslog/Zeek).",
        "2. REMOVE any false positives or unrelated routine telemetry (precision directly drives 70% of total score).",
        "3. Assign each confirmed ATT&CK tactic (^TA\\d{4}$) up to 3 strongest unique physical_ids.",
        "",
        "=== Evidence Dossier (chronological) ===",
    ]
    ordered = sorted(
        dossier_events,
        key=lambda e: (e.timestamp if e.timestamp is not None else -1.0, e.physical_id),
    )
    for evt in ordered[:max_events]:
        tag = "[DRAFT]" if evt.physical_id in draft_set else "[CTX]"
        lines.append(f"{tag} {evt.to_prompt_line(max_len=300)}")

    return [
        {"role": "system", "content": SYSTEM_VERIFIER_PROMPT},
        {"role": "user", "content": "\n".join(lines)},
    ]


def build_chain_verification_messages(
    scenario_name: str,
    chains: list[AttackChain],
    events_by_id: dict[str, NormalizedEvent],
    *,
    max_events: int = 60,
) -> list[dict[str, str]]:
    """Build compact prompt messages summarizing candidate chains and their events."""
    lines: list[str] = [
        f"Scenario: {scenario_name}",
        f"Candidate chains: {len(chains)}",
        "",
        "Review the candidate attack chains and normalized log events below. "
        "Keep ONLY true malicious records (including genuine cross-source duplicates of the same malicious action) "
        "and map each observed ATT&CK tactic to up to 3 strongest physical IDs.",
        "",
    ]

    emitted = 0
    seen_ids: set[str] = set()
    for chain in chains:
        if emitted >= max_events:
            break
        ta_hint = ", ".join(sorted(chain.tactic_candidates.keys())) or "none"
        lines.append(
            f"=== {chain.chain_id} | host={chain.host} | score={chain.score:.2f} | "
            f"seeds={len(chain.seed_ids)} | members={len(chain.member_ids)} | ta_hints=[{ta_hint}] ==="
        )
        if chain.reasons:
            lines.append("Reasons: " + "; ".join(chain.reasons[:4]))
        for pid in chain.member_ids:
            if pid in seen_ids:
                continue
            evt = events_by_id.get(pid)
            if evt is None:
                continue
            seen_ids.add(pid)
            marker = "[SEED]" if pid in chain.seed_ids else "[CORR]"
            lines.append(f"{marker} {evt.to_prompt_line()}")
            emitted += 1
            if emitted >= max_events:
                break
        lines.append("")

    return [
        {"role": "system", "content": SYSTEM_VERIFIER_PROMPT},
        {"role": "user", "content": "\n".join(lines)},
    ]
