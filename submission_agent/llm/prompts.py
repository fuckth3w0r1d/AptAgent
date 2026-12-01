from __future__ import annotations

from collections import defaultdict

from submission_agent.schema import AttackChain, NormalizedEvent

PROMPT_VERSION = "v5"

SYSTEM_CHAIN_VERIFIER_PROMPT = """You are a senior Tier-3 SOC / DFIR analyst adjudicating candidate multi-source security telemetry from an isolated enterprise environment.

Scoring objective:
1. High Precision on `confirmed_physical_ids` (P_ID drives 70% of total score: StepScore 50% + F1_ID 20%).
2. Complete Step Coverage across the true attack chain:
   - For EVERY confirmed malicious PID, KEEP its full observed lifecycle records: PROCESS:CREATE, suspicious non-OS MODULE:LOAD, FILE:CREATE/WRITE/READ, FLOW:CONNECT, AND PROCESS:TERMINATE (Sysmon:5 / WinSec:4689).
   - KEEP exact cross-source mirror records of the same malicious action (eCAR, Sysmon, WinSec, Syslog, and Zeek conn/ssl/files/x509).
   - KEEP ONLY the immediately preceding compromised interactive login of the same compromised user.
3. Conservative, high-precision ATT&CK Tactic mapping (`ta_physical_ids`, 30%):
   - Keys MUST match `^TA\\d{4}$`, up to 3 best unique physical IDs per tactic ordered highest-confidence first.
   - ONLY emit a tactic when directly supported by explicit telemetry.

Rules:
- ONLY output physical_ids explicitly present in the provided dossier. Never invent IDs.
- Reject routine admin automation, scheduled scripts, healthchecks, and normal CDN/update traffic.
- Output STRICT compact JSON only:
{"confirmed_physical_ids":["pr-..."],"ta_physical_ids":{"TA0002":["pr-..."]},"brief_reasoning":"..."}
"""

SYSTEM_VERIFIER_PROMPT = """You are a senior Tier-3 SOC / DFIR precision adjudicator auditing a compressed provenance dossier from an isolated enterprise scenario.

Your sole responsibility is maximizing precision (P_ID) and step completeness by selecting malicious action block IDs (`B1`, `B2`, ...):
1. Each bullet `B<n>` represents a deduplicated semantic action grouping all cross-source mirrors (eCAR, Sysmon, WinSec, Syslog, or linked Zeek conn/ssl/files/x509). Selecting `B<n>` automatically includes ALL underlying mirror records.
2. For EVERY confirmed malicious PID, KEEP its true attack lifecycle blocks: PROCESS:CREATE, MODULE:LOAD occurring during the active attack/startup window (within a few minutes of creation or malicious activity), FILE:*, FLOW:CONNECT, AND PROCESS:TERMINATE (Sysmon:5 / WinSec:4689 — keep terminate events even when they happen hours later).
3. EXCLUDE isolated delayed background OS DLL loads occurring long after the active attack window (e.g., 30+ minutes to hours later with no accompanying malicious action).
4. KEEP ONLY the immediately preceding interactive login (`LOGIN` / `WinSec:4624` / `syslog:login`) of the SAME compromised user; drop logins belonging to other unrelated users.
5. DROP routine admin automation (such as read-only PowerShell `Get-Service`/`Get-Process` checks), scheduled healthchecks, monitoring noise, and normal CDN/update traffic.
6. NEVER invent block IDs; cite ONLY block IDs (`B1`, `B2`, ...) explicitly present in the dossier.

Keep internal reasoning concise and output STRICT compact JSON ONLY (no markdown, no tactic mapping):
{"keep_blocks":["B1","B2"],"storyline_summary":"1-2 concise sentences describing the confirmed attack chain"}
"""

SYSTEM_TA_MAPPER_PROMPT = """You are a MITRE ATT&CK specialist mapping an ALREADY-CONFIRMED attack chain to high-precision ATT&CK Tactics (`ta_physical_ids`).

Standard ATT&CK Enterprise Tactic Reference:
- TA0001 (Initial Access): ONLY when explicit initial entry telemetry exists (phishing email/browser download delivery, public-facing exploit, or external initial valid-account compromise). Do NOT emit TA0001 solely because a user ran a local file from Downloads.
- TA0002 (Execution): command-line/shell interpreters, malicious scripts (PowerShell/VBS/BAT/sh/python), payload binary execution.
- TA0003 (Persistence): ONLY when explicit persistence installation is evidenced (scheduled task/cron, Run/Startup registry key, service creation/config hijack, startup folder, SSH authorized_keys, webshell, or persistent system/device backdoor implant). Do NOT emit TA0003 merely for temp/AppData script drops or standalone DLL sideloading.
- TA0004 (Privilege Escalation): explicit UAC bypass, token/sudo/suid elevation, or privileged service escalation.
- TA0005 (Defense Evasion): masquerading, encoded/hidden execution, artifact/log deletion, DLL sideloading/search-order hijacking, proxy execution (rundll32/regsvr32/mshta/wscript), disabling controls.
- TA0006 (Credential Access): LSASS/SAM/NTDS/shadow/keychain/token/password/memory-dump credential harvesting or brute force.
- TA0007 (Discovery): explicit system, network, account, AD, or configuration reconnaissance commands (whoami, ipconfig, net, nltest, ps, uname, id, config/version enumeration).
- TA0008 (Lateral Movement): remote service/task creation or SMB/WinRM/WMI/RDP/SSH pivoting to another internal host.
- TA0009 (Collection): explicit staging, archiving, compressing, or dumping of sensitive files, emails, or memory/crash dumps.
- TA0010 (Exfiltration): outbound transfer/upload of staged or collected data to an external destination.
- TA0011 (Command and Control): beaconing, raw-IP or suspicious external HTTP/HTTPS/DNS channels, self-signed IP TLS certs, remote payload staging/retrieval.
- TA0040 (Impact): ransomware encryption, data/service destruction, defacement, system wipe or shutdown.

Strict Rules:
1. Precision matters equally with recall (wrong tactics penalize F1_TA heavily): emit ONLY tactics directly evidenced by explicit confirmed telemetry — NEVER speculate TA0001, TA0003, TA0007, TA0008, or TA0009 without direct log evidence.
2. Keys MUST match `^TA\\d{4}$`. Values MUST cite ONLY event aliases (`E1`, `E2`, ...) from the list below.
3. For each tactic, return 1 to 3 UNIQUE highest-confidence event aliases ordered best-first.
4. Prefer primary action records (PROCESS:CREATE, MODULE:LOAD, FILE:CREATE/WRITE, FLOW:CONNECT, zeek:conn/ssl/http/x509) over PROCESS:TERMINATE records when ranking Top-3 evidence.

Keep internal reasoning concise and output STRICT compact JSON ONLY:
{"ta_physical_ids":{"TA0002":["E1","E2"]}}
"""

SYSTEM_INVESTIGATOR_PROMPT = """You are an automated Tier-3 DFIR Investigator analyzing an isolated enterprise log scenario within a strict step budget.

Workflow:
1. Inspect the scenario rarity overview and initial provenance chains across hosts.
2. Call read-only forensic tools selectively to close concrete evidence gaps before concluding:
   - Prefer structured tools (`query_process_tree`, `query_file_activity`, `query_network_flow`, `query_host_timeline`, `query_cross_source_siblings`) over broad SQL scans.
   - Pass timestamps directly as ISO-8601 strings copied from logs (e.g., "2024-01-01T11:30:19Z"); never convert to Unix epoch manually.
   - If a tool discovers a new consumer PID (e.g., a service loading a dropped DLL/file), suspicious child PID, or suspicious external IP, follow up with `query_process_tree` or `query_network_flow` BEFORE concluding.
   - Use `run_sql` ONLY for narrow targeted filters (always include `physical_id`, keep `LIMIT <= 25`, and note `ts` is Unix epoch float — use `unixepoch('ISO')` for time bounds).
   - Verify whether a candidate chain is routine administration (drop if benign).
3. As soon as all discovered malicious PIDs, dropped-file consumers, and external flows are traced (or on the final step), output `action = "conclude"`.

Evidence inclusion rules:
- For confirmed malicious PIDs, INCLUDE their full active-window lifecycle (CREATE, active-window MODULE:LOAD, FILE:*, FLOW:CONNECT, TERMINATE / Sysmon:5 / WinSec:4689), all cross-source mirrors, and the immediately preceding compromised login of the same user.
- NEVER invent physical_ids; cite only IDs observed in the prompt or tool outputs.
- Emit only directly evidenced ATT&CK tactics (^TA\\d{4}$), max 3 best unique IDs per tactic.

Return STRICT compact JSON ONLY in one of two formats:
Format A (up to 3 tool calls):
{"action":"tool_call","rationale":"short reason","calls":[{"name":"query_file_activity","args":{"host":"host-a","path_substr":"sample.dll"}}]}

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
        {"role": "system", "content": SYSTEM_CHAIN_VERIFIER_PROMPT},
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
        lines.append(
            "(No high-confidence seeds; inspect overview rare images/IPs with tools if suspicious.)"
        )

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
) -> tuple[list[dict[str, str]], dict[str, list[str]]]:
    draft_set = set(draft_ids)
    ordered = sorted(
        dossier_events,
        key=lambda e: (e.timestamp if e.timestamp is not None else -1.0, e.physical_id),
    )[:max_events]

    compressed_lines, block_id_map = _render_compressed_dossier(ordered, draft_set)
    lines: list[str] = [
        f"Scenario: {scenario_name}",
        f"Investigator summary: {storyline_summary or '(none)'}",
        f"Draft selected: {len(draft_ids)} of {len(ordered)} dossier events ({len(block_id_map)} action blocks) | Draft tactics: {sorted(draft_tactics)}",
        "",
        "Audit the compressed dossier below and return ONLY true malicious block IDs in `keep_blocks` (keeping active-window lifecycle & terminate blocks, excluding delayed background DLL noise, other users' logins, and routine admin checks).",
        "",
        "=== Compressed Evidence Dossier ===",
        *compressed_lines,
    ]

    messages = [
        {"role": "system", "content": SYSTEM_VERIFIER_PROMPT},
        {"role": "user", "content": "\n".join(lines)},
    ]
    return messages, block_id_map


def build_ta_mapper_messages(
    scenario_name: str,
    confirmed_events: list[NormalizedEvent],
    storyline_summary: str,
    *,
    max_events: int = 40,
) -> tuple[list[dict[str, str]], dict[str, str]]:
    ordered = sorted(
        confirmed_events,
        key=lambda e: (e.timestamp if e.timestamp is not None else -1.0, e.physical_id),
    )[:max_events]

    alias_map: dict[str, str] = {}
    lines: list[str] = [
        f"Scenario: {scenario_name} | Confirmed malicious events: {len(ordered)}",
        f"Attack storyline: {storyline_summary or '(none)'}",
        "",
        "Map ALL directly evidenced ATT&CK tactics (^TA\\d{4}$) to Top-3 unique event aliases (`E1`, `E2`, ...) from the confirmed events below:",
        "",
        "=== Confirmed Malicious Events ===",
    ]
    for idx, evt in enumerate(ordered, start=1):
        alias = f"E{idx}"
        alias_map[alias] = evt.physical_id
        lines.append(evt.to_prompt_line(max_len=280, alias=alias))

    messages = [
        {"role": "system", "content": SYSTEM_TA_MAPPER_PROMPT},
        {"role": "user", "content": "\n".join(lines)},
    ]
    return messages, alias_map


def _render_compressed_dossier(
    ordered: list[NormalizedEvent],
    draft_set: set[str],
) -> tuple[list[str], dict[str, list[str]]]:
    host_groups: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    zeek_events: list[NormalizedEvent] = []

    for evt in ordered:
        if evt.source_type.startswith("zeek_"):
            zeek_events.append(evt)
        else:
            host_groups[(evt.host or "-", evt.pid or "")].append(evt)

    sections: list[tuple[float, str, bool, list[list[NormalizedEvent]]]] = []

    for (host, pid), evts in host_groups.items():
        first_ts = min((e.timestamp for e in evts if e.timestamp is not None), default=0.0)
        if pid:
            rep = _pick_entity_header_event(evts)
            header = f"### host={host} | pid={pid}"
            if rep.ppid:
                header += f" (ppid={rep.ppid})"
            if rep.user:
                header += f" | user={rep.user}"
            if rep.image_path:
                header += f" | img={rep.image_path}"
            if rep.parent_image:
                header += f" | pimg={rep.parent_image}"
        else:
            header = f"### host={host} | session/no-pid"

        blocks = _collapse_host_blocks(evts, merge_by_bucket=bool(pid))
        sections.append((first_ts, header, False, blocks))

    if zeek_events:
        first_z_ts = min((e.timestamp for e in zeek_events if e.timestamp is not None), default=0.0)
        z_blocks = _collapse_zeek_blocks(zeek_events)
        sections.append((first_z_ts, "### network/zeek", True, z_blocks))

    sections.sort(key=lambda item: (item[0], item[1]))
    rendered: list[str] = []
    block_id_map: dict[str, list[str]] = {}
    block_num = 0
    for _, header, is_zeek, blocks in sections:
        rendered.append(header)
        for block in blocks:
            block_num += 1
            bid = f"B{block_num}"
            block_id_map[bid] = [e.physical_id for e in block]
            if is_zeek:
                rendered.append(_format_zeek_block(bid, block, draft_set))
            else:
                rendered.append(_format_action_block(bid, block, draft_set))
        rendered.append("")
    return rendered, block_id_map


def _pick_entity_header_event(evts: list[NormalizedEvent]) -> NormalizedEvent:
    best = evts[0]
    best_score = -1
    for evt in evts:
        score = (
            (3 if evt.image_path else 0)
            + (2 if evt.ppid else 0)
            + (1 if evt.user else 0)
            + (1 if evt.parent_image else 0)
        )
        if score > best_score:
            best = evt
            best_score = score
    return best


def _collapse_host_blocks(
    evts: list[NormalizedEvent],
    *,
    merge_by_bucket: bool,
) -> list[list[NormalizedEvent]]:
    if not merge_by_bucket:
        return [[evt] for evt in evts]

    blocks: list[list[NormalizedEvent]] = []
    for evt in evts:
        bucket = evt.action_bucket()
        merged = False
        for block in reversed(blocks):
            last = block[-1]
            if last.action_bucket() != bucket:
                continue
            if (
                evt.timestamp is not None
                and last.timestamp is not None
                and abs(evt.timestamp - last.timestamp) <= 3.0
            ):
                block.append(evt)
                merged = True
                break
        if not merged:
            blocks.append([evt])
    return blocks


def _collapse_zeek_blocks(evts: list[NormalizedEvent]) -> list[list[NormalizedEvent]]:
    parent: dict[int, int] = {i: i for i in range(len(evts))}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    key_owner: dict[str, int] = {}
    for idx, evt in enumerate(evts):
        keys: list[str] = []
        if evt.uid:
            keys.append(evt.uid)
        if evt.extra:
            fuid = evt.extra.get("fuid")
            if isinstance(fuid, str) and fuid:
                keys.append(fuid)
            chain = evt.extra.get("cert_chain_fuids")
            if isinstance(chain, list):
                keys.extend(str(item) for item in chain if isinstance(item, str) and item)
        for key in keys:
            owner = key_owner.get(key)
            if owner is None:
                key_owner[key] = idx
            else:
                union(owner, idx)

    grouped: dict[int, list[NormalizedEvent]] = defaultdict(list)
    for idx, evt in enumerate(evts):
        grouped[find(idx)].append(evt)

    blocks = list(grouped.values())
    blocks.sort(
        key=lambda b: (
            min((e.timestamp for e in b if e.timestamp is not None), default=-1.0),
            b[0].physical_id,
        )
    )
    return blocks


def _block_draft_tag(block: list[NormalizedEvent], draft_set: set[str]) -> str:
    in_draft = sum(1 for evt in block if evt.physical_id in draft_set)
    if in_draft == len(block):
        return "[DRAFT]"
    if in_draft > 0:
        return "[PARTIAL]"
    return "[CTX]"


def _format_action_block(
    block_id: str,
    block: list[NormalizedEvent],
    draft_set: set[str],
) -> str:
    tag = _block_draft_tag(block, draft_set)
    rep = max(
        block,
        key=lambda e: (
            bool(e.command_line),
            len(e.command_line),
            bool(e.target_path),
            bool(e.dst_ip or e.domain),
            bool(e.summary),
        ),
    )
    sources = ",".join(dict.fromkeys(e.source_type for e in block))
    bucket = rep.action_bucket()
    parts: list[str] = [f"  {block_id} {tag} {rep.ts_iso()} {bucket} ({sources}; {len(block)}r)"]

    if rep.user and not rep.pid:
        parts.append(f"user={rep.user}")
    if rep.command_line:
        parts.append(f"cmd={_clip(rep.command_line, 360)}")
    if rep.target_path:
        parts.append(f"target={_clip(rep.target_path, 160)}")
    if rep.dst_ip or rep.domain:
        dst = rep.domain or rep.dst_ip
        if rep.dst_port:
            dst = f"{dst}:{rep.dst_port}"
        parts.append(f"dst={dst}")
    if rep.url:
        parts.append(f"url={_clip(rep.url, 100)}")
    if rep.summary and not rep.command_line:
        parts.append(f"msg={_clip(rep.summary, 100)}")

    return " | ".join(parts)


def _format_zeek_block(
    block_id: str,
    block: list[NormalizedEvent],
    draft_set: set[str],
) -> str:
    tag = _block_draft_tag(block, draft_set)
    first = block[0]
    sources = ",".join(dict.fromkeys(e.source_type for e in block))
    parts: list[str] = [f"  {block_id} {tag} {first.ts_iso()} ZEEK_FLOW ({sources}; {len(block)}r)"]

    src_ep = next((f"{e.src_ip}:{e.src_port}" for e in block if e.src_ip), "")
    dst_ep = next(
        (
            f"{e.domain or e.dst_ip}:{e.dst_port}" if e.dst_port else (e.domain or e.dst_ip)
            for e in block
            if e.dst_ip or e.domain
        ),
        "",
    )
    if src_ep or dst_ep:
        parts.append(f"{src_ep or '-'}->{dst_ep or '-'}")

    url = next((e.url for e in block if e.url), "")
    if url:
        parts.append(f"url={_clip(url, 100)}")

    targets = list(dict.fromkeys(e.target_path for e in block if e.target_path))
    if targets:
        parts.append(f"cert/target={_clip('; '.join(targets[:2]), 100)}")

    summaries = list(dict.fromkeys(e.summary for e in block if e.summary))
    if summaries:
        parts.append(f"msg={_clip('; '.join(summaries[:2]), 110)}")

    return " | ".join(parts)


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."
