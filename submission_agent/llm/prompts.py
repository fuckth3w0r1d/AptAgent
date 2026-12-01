"""Versioned prompt templates for attack-chain investigation, verification, and TA mapping."""

from __future__ import annotations

from submission_agent.schema import AttackChain, NormalizedEvent

PROMPT_VERSION = "v3"

SYSTEM_VERIFIER_PROMPT = """You are a senior Tier-3 SOC / DFIR analyst adjudicating candidate multi-source security telemetry from an isolated enterprise environment.

Scoring objective:
1. High Precision on `confirmed_physical_ids` (P_ID drives 70% of total score: StepScore 50% + F1_ID 20%).
2. Complete Step Coverage across the true attack chain:
   - For EVERY confirmed malicious PID, KEEP its full observed lifecycle records: PROCESS:CREATE, MODULE:LOAD (Sysmon:7), FILE:CREATE/WRITE/READ (Sysmon:11), FLOW:CONNECT, AND PROCESS:TERMINATE (Sysmon:5 / WinSec:4689).
   - KEEP exact cross-source mirror records of the same malicious action (eCAR, Sysmon, WinSec, Syslog, and Zeek conn/ssl/files/x509).
   - KEEP the immediately preceding compromised interactive login (USER_SESSION:LOGIN / WinSec:4624 / syslog:login) that initiated the attack session.
3. Conservative, high-precision ATT&CK Tactic mapping (`ta_physical_ids`, 30%):
   - Keys MUST match `^TA\\d{4}$`, up to 3 best unique physical IDs per tactic ordered highest-confidence first.
   - ONLY emit a tactic when directly supported by explicit telemetry. Do NOT speculate TA0003 (Persistence) merely from writing temporary files to AppData/Temp without a persistence mechanism (Run key, scheduled task, service, startup, cron, SSH key); do NOT speculate TA0006 or TA0008 without explicit credential access or lateral movement telemetry.

Rules:
- ONLY output physical_ids explicitly present in the provided dossier. Never invent IDs.
- Reject routine admin automation, scheduled scripts, healthchecks, and normal CDN/update traffic.
- Keep reasoning ultra-brief (<= 1 sentence) and output STRICT compact JSON only:
{"confirmed_physical_ids":["pr-..."],"ta_physical_ids":{"TA0002":["pr-..."]},"brief_reasoning":"..."}
"""

SYSTEM_INVESTIGATOR_PROMPT = """You are an automated Tier-3 DFIR Investigator analyzing an isolated enterprise log scenario within a strict step budget.

Workflow:
1. Inspect the scenario rarity overview and initial provenance chains across hosts.
2. Call read-only forensic tools ONLY when needed to:
   - Trace full malicious process trees, dropped-file consumer processes (`query_file_activity`), preceding interactive logins (`query_host_timeline`), or host<->Zeek network/TLS flows (`query_network_flow`).
   - Pull missing cross-source mirrors (`query_cross_source_siblings`) for confirmed malicious actions.
   - Verify whether a candidate chain is routine administration (drop if benign).
3. As soon as the attack storyline is complete (or on the final step), output `action = "conclude"`.

Evidence inclusion rules:
- For confirmed malicious PIDs, INCLUDE their full lifecycle (CREATE, MODULE:LOAD, FILE:*, FLOW:CONNECT, TERMINATE / Sysmon:5 / WinSec:4689), all cross-source mirrors, and the immediately preceding compromised login.
- NEVER invent physical_ids; cite only IDs observed in the prompt or tool outputs.
- Be conservative with `ta_physical_ids`: emit only directly evidenced ATT&CK tactics (^TA\\d{4}$), max 3 best unique IDs per tactic; do not guess TA0003/TA0006/TA0008 without direct evidence.

Return STRICT compact JSON ONLY in one of two formats:
Format A (up to 3 tool calls):
{"action":"tool_call","rationale":"short reason","calls":[{"name":"query_file_activity","args":{"host":"web-01","path_substr":"version.dll"}}]}

Format B (conclude):
{"action":"conclude","storyline_summary":"1-2 sentences","confirmed_physical_ids":["pr-..."],"ta_physical_ids":{"TA0002":["pr-..."]}}
"""


def build_chain_verification_messages(
    scenario_name: str,
    chains: list[AttackChain],
    events_by_id: dict[str, NormalizedEvent],
    *,
    max_events: int = 60,
) -> list[dict[str, str]]:
    lines: list[str] = [
        f"Scenario: {scenario_name} | Candidate chains: {len(chains)}",
        "Select ONLY true malicious records (including full process lifecycle & cross-source mirrors) and map directly evidenced ATT&CK tactics (max 3 IDs per TA).",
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
    lines: list[str] = [
        f"Scenario: {scenario_name} | Max investigation steps: {max_steps}",
        "",
        tools_doc,
        "",
        "=== Scenario Rarity Overview ===",
        overview_text,
        "",
        f"=== Initial Provenance Chains ({len(chains)}) ===",
    ]
    emitted = 0
    seen: set[str] = set()
    for chain in chains:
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
        lines.append("(No high-confidence seeds; inspect overview rare images/IPs with tools if suspicious.)")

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
    draft_set = set(draft_ids)
    lines: list[str] = [
        f"Scenario: {scenario_name}",
        f"Investigator summary: {storyline_summary or '(none)'}",
        f"Draft count: {len(draft_ids)} | Draft tactics: {sorted(draft_tactics)}",
        "",
        "Audit the chronological dossier below:",
        "- Keep all true attack steps, full lifecycle records (including PROCESS:TERMINATE / Sysmon:5 / WinSec:4689) of confirmed malicious PIDs, cross-source mirrors, and preceding compromised login.",
        "- Drop unrelated routine administration or benign traffic.",
        "- Emit ONLY directly evidenced ATT&CK tactics (max 3 best unique IDs per TA). Keep JSON compact.",
        "",
        "=== Evidence Dossier ===",
    ]
    ordered = sorted(
        dossier_events,
        key=lambda e: (e.timestamp if e.timestamp is not None else -1.0, e.physical_id),
    )
    for evt in ordered[:max_events]:
        tag = "[DRAFT]" if evt.physical_id in draft_set else "[CTX]"
        lines.append(f"{tag} {evt.to_prompt_line(max_len=280)}")

    return [
        {"role": "system", "content": SYSTEM_VERIFIER_PROMPT},
        {"role": "user", "content": "\n".join(lines)},
    ]
