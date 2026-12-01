from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _sample_benign_background(
    src_scenario: Path,
    dest_dir: Path,
    *,
    max_lines_per_file: int = 350,
) -> tuple[dict[str, dict[str, Any]], dict[str, int]]:
    src_index = json.loads((src_scenario / "Label_Index.json").read_text(encoding="utf-8"))
    src_label = json.loads((src_scenario / "Label.json").read_text(encoding="utf-8"))
    attack_ids = set(src_label.get("physical_id_set", []))

    by_file: dict[str, list[tuple[int, str]]] = defaultdict(list)
    for pid, meta in src_index.items():
        if pid in attack_ids:
            continue
        fp = meta["filepath"]
        if fp.endswith(".xml") or fp.endswith(".bash_history"):
            continue
        by_file[fp].append((int(meta["linenumber"]), pid))

    out_index: dict[str, dict[str, Any]] = {}
    line_counts: dict[str, int] = {}
    data_out = dest_dir / "data"
    data_out.mkdir(parents=True, exist_ok=True)

    for rel_fp in sorted(by_file):
        entries = sorted(by_file[rel_fp])[:max_lines_per_file]
        if not entries:
            continue
        src_rel = Path(rel_fp)
        if src_rel.parts and src_rel.parts[0] == "data":
            src_rel = Path(*src_rel.parts[1:])
        src_file = src_scenario / "data" / src_rel
        if not src_file.is_file():
            continue
        wanted_lines = {ln: pid for ln, pid in entries}
        max_ln = max(wanted_lines)
        kept_lines: list[tuple[str, str]] = []
        with src_file.open("r", encoding="utf-8", errors="replace") as handle:
            for idx, raw_line in enumerate(handle, start=1):
                pid = wanted_lines.get(idx)
                if pid is not None:
                    kept_lines.append((pid, raw_line.rstrip("\r\n")))
                if idx >= max_ln:
                    break
        if not kept_lines:
            continue
        dst_file = data_out / src_rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        dst_file.write_text("\n".join(line for _, line in kept_lines) + "\n", encoding="utf-8")
        for new_ln, (pid, _) in enumerate(kept_lines, start=1):
            out_index[pid] = {"filepath": rel_fp, "linenumber": new_ln}
        line_counts[rel_fp] = len(kept_lines)

    return out_index, line_counts


def _append_line(
    dest_dir: Path,
    index: dict[str, dict[str, Any]],
    line_counts: dict[str, int],
    *,
    physical_id: str,
    rel_filepath: str,
    line_text: str,
) -> None:
    rel = Path(rel_filepath)
    if rel.parts and rel.parts[0] == "data":
        rel = Path(*rel.parts[1:])
    target = dest_dir / "data" / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(line_text + "\n")
    nxt = line_counts.get(rel_filepath, 0) + 1
    line_counts[rel_filepath] = nxt
    index[physical_id] = {"filepath": rel_filepath, "linenumber": nxt}


def _write_xml_events(
    dest_dir: Path,
    index: dict[str, dict[str, Any]],
    *,
    rel_filepath: str,
    events: list[tuple[str, str]],
) -> None:
    rel = Path(rel_filepath)
    if rel.parts and rel.parts[0] == "data":
        rel = Path(*rel.parts[1:])
    target = dest_dir / "data" / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    body = "<Events>\n" + "\n".join(xml for _, xml in events) + "\n</Events>\n"
    target.write_text(body, encoding="utf-8")
    for idx, (pid, _) in enumerate(events, start=1):
        index[pid] = {"filepath": rel_filepath, "linenumber": idx}


def build_v4_blind_sim() -> None:
    src = REPO_ROOT / "train" / "2024-05-30-apt28"
    out_root = REPO_ROOT / "data" / "external" / "v4_blind_sim"
    out_root.mkdir(parents=True, exist_ok=True)

    s1 = out_root / "blind-zero-p0-smtp-lotl"
    idx1, cnt1 = _sample_benign_background(src, s1, max_lines_per_file=260)
    _append_line(
        s1,
        idx1,
        cnt1,
        physical_id="pr-b1-smtp",
        rel_filepath="data/SENSOR-NET-01/smtp.json",
        line_text=json.dumps(
            {
                "ts": 1717050000.0,
                "uid": "CblindSmtp01",
                "id.orig_h": "198.51.100.44",
                "id.orig_p": 48211,
                "id.resp_h": "10.20.40.20",
                "id.resp_p": 25,
                "mailfrom": "billing@partner-wire.example",
                "rcptto": ["diego.ramirez@example.local"],
                "subject": "Urgent Q4 Wire Invoice - Action Required",
                "user_agent": "CustomMailer 1.0",
            }
        ),
    )
    _append_line(
        s1,
        idx1,
        cnt1,
        physical_id="pr-b1-exec",
        rel_filepath="data/WKS-FIN-014.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717050060000,
                "hostname": "WKS-FIN-014",
                "object": "PROCESS",
                "action": "CREATE",
                "pid": 6120,
                "ppid": 1440,
                "principal": "diego.ramirez",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\wscript.exe",
                    "parent_image_path": "C:\\Windows\\explorer.exe",
                    "command_line": "wscript.exe C:\\Users\\diego.ramirez\\Documents\\invoice_q4_review.js",
                },
            }
        ),
    )
    _append_line(
        s1,
        idx1,
        cnt1,
        physical_id="pr-b1-disc",
        rel_filepath="data/WKS-FIN-014.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717050068000,
                "hostname": "WKS-FIN-014",
                "object": "PROCESS",
                "action": "CREATE",
                "pid": 6124,
                "ppid": 6120,
                "principal": "diego.ramirez",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\cmd.exe",
                    "parent_image_path": "C:\\Windows\\System32\\wscript.exe",
                    "command_line": "cmd.exe /c systeminfo && netstat -ano",
                },
            }
        ),
    )
    _append_line(
        s1,
        idx1,
        cnt1,
        physical_id="pr-b1-flow",
        rel_filepath="data/WKS-FIN-014.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717050075000,
                "hostname": "WKS-FIN-014",
                "object": "FLOW",
                "action": "CONNECT",
                "pid": 6120,
                "principal": "diego.ramirez",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\wscript.exe",
                    "src_ip": "10.20.20.14",
                    "src_port": 54321,
                    "dst_ip": "198.51.100.44",
                    "dst_port": 8443,
                    "direction": "OUTBOUND",
                    "protocol": "tcp",
                },
            }
        ),
    )
    _append_line(
        s1,
        idx1,
        cnt1,
        physical_id="pr-b1-conn",
        rel_filepath="data/SENSOR-NET-01/conn.json",
        line_text=json.dumps(
            {
                "ts": 1717050075.1,
                "uid": "CblindC2Flow01",
                "id.orig_h": "10.20.20.14",
                "id.orig_p": 54321,
                "id.resp_h": "198.51.100.44",
                "id.resp_p": 8443,
                "proto": "tcp",
                "conn_state": "SF",
                "orig_bytes": 18400,
                "resp_bytes": 4200,
            }
        ),
    )
    _append_line(
        s1,
        idx1,
        cnt1,
        physical_id="pr-b1-term",
        rel_filepath="data/WKS-FIN-014.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717050090000,
                "hostname": "WKS-FIN-014",
                "object": "PROCESS",
                "action": "TERMINATE",
                "pid": 6120,
                "principal": "diego.ramirez",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\wscript.exe",
                },
            }
        ),
    )
    (s1 / "Label_Index.json").write_text(json.dumps(idx1, indent=2), encoding="utf-8")
    (s1 / "Label.json").write_text(
        json.dumps(
            {
                "ta_physical_ids": {
                    "TA0001": ["pr-b1-smtp"],
                    "TA0002": ["pr-b1-exec"],
                    "TA0007": ["pr-b1-disc"],
                    "TA0011": ["pr-b1-flow", "pr-b1-conn"],
                },
                "physical_id_set": [
                    "pr-b1-smtp",
                    "pr-b1-exec",
                    "pr-b1-disc",
                    "pr-b1-flow",
                    "pr-b1-conn",
                    "pr-b1-term",
                ],
                "storyline_attack_steps": {
                    "S1": ["pr-b1-smtp"],
                    "S2": ["pr-b1-exec", "pr-b1-term"],
                    "S3": ["pr-b1-disc"],
                    "S4": ["pr-b1-flow", "pr-b1-conn"],
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    s2 = out_root / "blind-web-rce-lateral-dc"
    idx2, cnt2 = _sample_benign_background(src, s2, max_lines_per_file=260)
    _append_line(
        s2,
        idx2,
        cnt2,
        physical_id="pr-b2-web",
        rel_filepath="data/WEB-01.example.local/web_access.log",
        line_text='203.0.113.88 - - [30/May/2024:09:00:10 +0000] "POST /portal/api/upload.jsp?cmd=stage HTTP/1.1" 200 1024 "-" "python-requests/2.31"',
    )
    _append_line(
        s2,
        idx2,
        cnt2,
        physical_id="pr-b2-wexec",
        rel_filepath="data/WEB-01.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717059612000,
                "hostname": "WEB-01",
                "object": "PROCESS",
                "action": "CREATE",
                "pid": 7710,
                "ppid": 2200,
                "principal": "iis_app",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\cmd.exe",
                    "parent_image_path": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                    "command_line": "cmd.exe /c powershell -nop -w hidden -c Invoke-Command -ComputerName DC-01",
                },
            }
        ),
    )
    _append_line(
        s2,
        idx2,
        cnt2,
        physical_id="pr-b2-latflow",
        rel_filepath="data/WEB-01.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717059615000,
                "hostname": "WEB-01",
                "object": "FLOW",
                "action": "CONNECT",
                "pid": 7710,
                "principal": "iis_app",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\cmd.exe",
                    "src_ip": "10.20.50.10",
                    "src_port": 51010,
                    "dst_ip": "10.20.10.10",
                    "dst_port": 5985,
                    "direction": "OUTBOUND",
                    "protocol": "tcp",
                },
            }
        ),
    )
    _write_xml_events(
        s2,
        idx2,
        rel_filepath="data/DC-01.example.local/windows_event_security.xml",
        events=[
            (
                "pr-b2-dclogin",
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                "<System><Channel>Security</Channel><EventID>4624</EventID>"
                "<TimeCreated SystemTime='2024-05-30T09:00:16.000Z'/><Computer>DC-01.example.local</Computer></System>"
                "<EventData><Data Name='TargetUserName'>svc_backup</Data><Data Name='LogonType'>3</Data>"
                "<Data Name='IpAddress'>10.20.50.10</Data><Data Name='TargetLogonId'>0x77b21</Data></EventData></Event>",
            )
        ],
    )
    _append_line(
        s2,
        idx2,
        cnt2,
        physical_id="pr-b2-dcntds",
        rel_filepath="data/DC-01.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717059620000,
                "hostname": "DC-01",
                "object": "PROCESS",
                "action": "CREATE",
                "pid": 8820,
                "ppid": 3100,
                "principal": "svc_backup",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\ntdsutil.exe",
                    "parent_image_path": "C:\\Windows\\System32\\wsmprovhost.exe",
                    "command_line": "ntdsutil \"ac i ntds\" \"ifm\" \"create full C:\\ProgramData\\ifm_out\" q q",
                },
            }
        ),
    )
    _append_line(
        s2,
        idx2,
        cnt2,
        physical_id="pr-b2-exfil",
        rel_filepath="data/WEB-01.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717059640000,
                "hostname": "WEB-01",
                "object": "FLOW",
                "action": "CONNECT",
                "pid": 7710,
                "principal": "iis_app",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\cmd.exe",
                    "src_ip": "10.20.50.10",
                    "src_port": 51099,
                    "dst_ip": "203.0.113.88",
                    "dst_port": 8443,
                    "direction": "OUTBOUND",
                    "protocol": "tcp",
                },
            }
        ),
    )
    _append_line(
        s2,
        idx2,
        cnt2,
        physical_id="pr-b2-exfil-conn",
        rel_filepath="data/SENSOR-NET-01/conn.json",
        line_text=json.dumps(
            {
                "ts": 1717059640.2,
                "uid": "CblindExfil02",
                "id.orig_h": "10.20.50.10",
                "id.orig_p": 51099,
                "id.resp_h": "203.0.113.88",
                "id.resp_p": 8443,
                "proto": "tcp",
                "conn_state": "SF",
                "orig_bytes": 18500000,
                "resp_bytes": 2048,
            }
        ),
    )
    (s2 / "Label_Index.json").write_text(json.dumps(idx2, indent=2), encoding="utf-8")
    (s2 / "Label.json").write_text(
        json.dumps(
            {
                "ta_physical_ids": {
                    "TA0001": ["pr-b2-web"],
                    "TA0002": ["pr-b2-wexec"],
                    "TA0008": ["pr-b2-latflow", "pr-b2-dclogin"],
                    "TA0006": ["pr-b2-dcntds"],
                    "TA0010": ["pr-b2-exfil", "pr-b2-exfil-conn"],
                },
                "physical_id_set": [
                    "pr-b2-web",
                    "pr-b2-wexec",
                    "pr-b2-latflow",
                    "pr-b2-dclogin",
                    "pr-b2-dcntds",
                    "pr-b2-exfil",
                    "pr-b2-exfil-conn",
                ],
                "storyline_attack_steps": {
                    "S1": ["pr-b2-web"],
                    "S2": ["pr-b2-wexec"],
                    "S3": ["pr-b2-latflow", "pr-b2-dclogin"],
                    "S4": ["pr-b2-dcntds"],
                    "S5": ["pr-b2-exfil", "pr-b2-exfil-conn"],
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    s3 = out_root / "blind-delayed-task-multistage"
    idx3, cnt3 = _sample_benign_background(src, s3, max_lines_per_file=260)
    _append_line(
        s3,
        idx3,
        cnt3,
        physical_id="pr-b3-drop",
        rel_filepath="data/WKS-ENG-021.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717040000000,
                "hostname": "WKS-ENG-021",
                "object": "FILE",
                "action": "CREATE",
                "pid": 4410,
                "principal": "priya.patel",
                "properties": {
                    "image_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "file_path": "C:\\ProgramData\\sync_helper.exe",
                },
            }
        ),
    )
    _write_xml_events(
        s3,
        idx3,
        rel_filepath="data/WKS-ENG-021.example.local/windows_event_security.xml",
        events=[
            (
                "pr-b3-task",
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                "<System><Channel>Security</Channel><EventID>4698</EventID>"
                "<TimeCreated SystemTime='2024-05-30T03:33:25.000Z'/><Computer>WKS-ENG-021.example.local</Computer></System>"
                "<EventData><Data Name='SubjectUserName'>priya.patel</Data>"
                "<Data Name='TaskName'>\\TelemetrySyncTask</Data>"
                "<Data Name='TaskContent'><Exec><Command>C:\\ProgramData\\sync_helper.exe</Command></Exec></Data></EventData></Event>",
            )
        ],
    )
    _append_line(
        s3,
        idx3,
        cnt3,
        physical_id="pr-b3-stage2-exec",
        rel_filepath="data/WKS-ENG-021.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717054405000,
                "hostname": "WKS-ENG-021",
                "object": "PROCESS",
                "action": "CREATE",
                "pid": 9940,
                "ppid": 820,
                "principal": "priya.patel",
                "properties": {
                    "image_path": "C:\\ProgramData\\sync_helper.exe",
                    "parent_image_path": "C:\\Windows\\System32\\svchost.exe",
                    "command_line": "C:\\ProgramData\\sync_helper.exe --beacon",
                },
            }
        ),
    )
    _append_line(
        s3,
        idx3,
        cnt3,
        physical_id="pr-b3-stage2-flow",
        rel_filepath="data/WKS-ENG-021.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717054410000,
                "hostname": "WKS-ENG-021",
                "object": "FLOW",
                "action": "CONNECT",
                "pid": 9940,
                "principal": "priya.patel",
                "properties": {
                    "image_path": "C:\\ProgramData\\sync_helper.exe",
                    "src_ip": "10.20.20.21",
                    "src_port": 59901,
                    "dst_ip": "198.51.100.99",
                    "dst_port": 8080,
                    "direction": "OUTBOUND",
                    "protocol": "tcp",
                },
            }
        ),
    )
    _append_line(
        s3,
        idx3,
        cnt3,
        physical_id="pr-b3-stage2-term",
        rel_filepath="data/WKS-ENG-021.example.local/ecar.json",
        line_text=json.dumps(
            {
                "timestamp_ms": 1717054430000,
                "hostname": "WKS-ENG-021",
                "object": "PROCESS",
                "action": "TERMINATE",
                "pid": 9940,
                "principal": "priya.patel",
                "properties": {
                    "image_path": "C:\\ProgramData\\sync_helper.exe",
                },
            }
        ),
    )
    (s3 / "Label_Index.json").write_text(json.dumps(idx3, indent=2), encoding="utf-8")
    (s3 / "Label.json").write_text(
        json.dumps(
            {
                "ta_physical_ids": {
                    "TA0003": ["pr-b3-task"],
                    "TA0002": ["pr-b3-stage2-exec"],
                    "TA0011": ["pr-b3-stage2-flow"],
                },
                "physical_id_set": [
                    "pr-b3-drop",
                    "pr-b3-task",
                    "pr-b3-stage2-exec",
                    "pr-b3-stage2-flow",
                    "pr-b3-stage2-term",
                ],
                "storyline_attack_steps": {
                    "S1": ["pr-b3-drop"],
                    "S2": ["pr-b3-task"],
                    "S3": ["pr-b3-stage2-exec", "pr-b3-stage2-term"],
                    "S4": ["pr-b3-stage2-flow"],
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    s4 = out_root / "blind-pure-benign-enterprise"
    idx4, _ = _sample_benign_background(src, s4, max_lines_per_file=260)
    (s4 / "Label_Index.json").write_text(json.dumps(idx4, indent=2), encoding="utf-8")
    (s4 / "Label.json").write_text(
        json.dumps(
            {
                "ta_physical_ids": {},
                "physical_id_set": [],
                "storyline_attack_steps": {},
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print(
        f"Built v4_blind_sim under {out_root}: "
        f"s1={len(idx1)}, s2={len(idx2)}, s3={len(idx3)}, s4={len(idx4)}"
    )


if __name__ == "__main__":
    build_v4_blind_sim()
