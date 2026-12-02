from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from submission_agent.graph import ScenarioEntityGraph
from submission_agent.novelty import CrossScenarioBaseline, build_template_key, hash_template
from submission_agent.schema import NormalizedEvent


class TestNoveltyAndEntityGraph(unittest.TestCase):
    def test_template_normalization_is_host_and_user_invariant(self) -> None:
        e1 = NormalizedEvent(
            physical_id="pr-1",
            filepath="data/WKS-ENG-021.example.local/ecar.json",
            linenumber=1,
            source_type="ecar",
            host="wks-eng-021",
            event_type="eCAR:PROCESS:CREATE",
            action="CREATE",
            user="priya.patel",
            image_path=r"C:\Users\priya.patel\AppData\Local\App\app.exe",
            parent_image=r"C:\Windows\explorer.exe",
            command_line=r"C:\Users\priya.patel\AppData\Local\App\app.exe --host WKS-ENG-021.example.local --ip 10.20.20.21",
        )
        e2 = NormalizedEvent(
            physical_id="pr-2",
            filepath="data/WKS-RND-018.example.local/ecar.json",
            linenumber=1,
            source_type="ecar",
            host="wks-rnd-018",
            event_type="eCAR:PROCESS:CREATE",
            action="CREATE",
            user="jing.wang",
            image_path=r"C:\Users\jing.wang\AppData\Local\App\app.exe",
            parent_image=r"C:\Windows\explorer.exe",
            command_line=r"C:\Users\jing.wang\AppData\Local\App\app.exe --host WKS-RND-018.example.local --ip 10.20.30.99",
        )
        self.assertEqual(build_template_key(e1), build_template_key(e2))

    def test_flow_template_distinguishes_internal_and_external_ip(self) -> None:
        ev_int = NormalizedEvent(
            physical_id="pr-int",
            filepath="data/APP-LNX-02/ecar.json",
            linenumber=1,
            source_type="ecar",
            host="app-lnx-02",
            event_type="eCAR:FLOW:CONNECT",
            action="CONNECT",
            image_path="/usr/bin/java",
            command_line="/usr/bin/java -jar /opt/app/hc.jar --target internal",
            dst_ip="10.20.30.10",
            dst_port="443",
        )
        ev_ext = NormalizedEvent(
            physical_id="pr-ext",
            filepath="data/APP-LNX-02/ecar.json",
            linenumber=2,
            source_type="ecar",
            host="app-lnx-02",
            event_type="eCAR:FLOW:CONNECT",
            action="CONNECT",
            image_path="/usr/bin/java",
            command_line="/usr/bin/java -jar /opt/app/hc.jar --target internal",
            dst_ip="192.36.57.181",
            dst_port="443",
        )
        self.assertNotEqual(build_template_key(ev_int), build_template_key(ev_ext))

    def test_exact_object_id_and_multi_file_bridge_and_delayed_sys32_dll_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            host_dir = data_dir / "WEB-01.example.local"
            host_dir.mkdir(parents=True)

            lines = [
                json.dumps(
                    {
                        "timestamp_ms": 1704104087000,
                        "hostname": "WEB-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": "oid-cmd1",
                        "actorID": "oid-svc",
                        "pid": 1001,
                        "ppid": 500,
                        "principal": "SYSTEM",
                        "properties": {
                            "image_path": r"C:\Windows\System32\cmd.exe",
                            "parent_image_path": r"C:\Windows\System32\svchost.exe",
                            "command_line": r'cmd.exe /c copy "C:\Temp\a.dll" "C:\Windows\ADFS\x.dll"',
                            "logon_id": "0x3e7",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704104088000,
                        "hostname": "WEB-01",
                        "object": "FILE",
                        "action": "CREATE",
                        "objectID": "foid-dll",
                        "actorID": "oid-cmd1",
                        "pid": 1001,
                        "principal": "SYSTEM",
                        "properties": {
                            "image_path": r"C:\Windows\System32\cmd.exe",
                            "file_path": r"C:\Windows\ADFS\x.dll",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704104100000,
                        "hostname": "WEB-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": "oid-cmd2",
                        "actorID": "oid-svc",
                        "pid": 1002,
                        "ppid": 500,
                        "principal": "SYSTEM",
                        "properties": {
                            "image_path": r"C:\Windows\System32\cmd.exe",
                            "parent_image_path": r"C:\Windows\System32\svchost.exe",
                            "command_line": r'cmd.exe /c copy "C:\Temp\b.pri" "C:\Windows\Res\b.pri"',
                            "logon_id": "0x3e7",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704104101000,
                        "hostname": "WEB-01",
                        "object": "FILE",
                        "action": "CREATE",
                        "objectID": "foid-pri",
                        "actorID": "oid-cmd2",
                        "pid": 1002,
                        "principal": "SYSTEM",
                        "properties": {
                            "image_path": r"C:\Windows\System32\cmd.exe",
                            "file_path": r"C:\Windows\Res\b.pri",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704104200000,
                        "hostname": "WEB-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": "oid-host",
                        "actorID": "oid-services",
                        "pid": 2001,
                        "ppid": 400,
                        "principal": "SYSTEM",
                        "properties": {
                            "image_path": r"C:\Windows\ADFS\HostSvc.exe",
                            "parent_image_path": r"C:\Windows\System32\services.exe",
                            "command_line": r"C:\Windows\ADFS\HostSvc.exe",
                            "logon_id": "0x3e7",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704104201000,
                        "hostname": "WEB-01",
                        "object": "MODULE",
                        "action": "LOAD",
                        "objectID": "moid-startup",
                        "actorID": "oid-host",
                        "pid": 2001,
                        "principal": "SYSTEM",
                        "properties": {
                            "image_path": r"C:\Windows\ADFS\HostSvc.exe",
                            "file_path": r"C:\Windows\System32\kernelbase.dll",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704104220000,
                        "hostname": "WEB-01",
                        "object": "MODULE",
                        "action": "LOAD",
                        "objectID": "moid-hijack",
                        "actorID": "oid-host",
                        "pid": 2001,
                        "principal": "SYSTEM",
                        "properties": {
                            "image_path": r"C:\Windows\ADFS\HostSvc.exe",
                            "file_path": r"C:\Windows\ADFS\x.dll",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704104230000,
                        "hostname": "WEB-01",
                        "object": "FILE",
                        "action": "READ",
                        "objectID": "foid-pri",
                        "actorID": "oid-host",
                        "pid": 2001,
                        "principal": "SYSTEM",
                        "properties": {
                            "image_path": r"C:\Windows\ADFS\HostSvc.exe",
                            "file_path": r"C:\Windows\Res\b.pri",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704109999000,
                        "hostname": "WEB-01",
                        "object": "MODULE",
                        "action": "LOAD",
                        "objectID": "moid-late-noise",
                        "actorID": "oid-host",
                        "pid": 2001,
                        "principal": "SYSTEM",
                        "properties": {
                            "image_path": r"C:\Windows\ADFS\HostSvc.exe",
                            "file_path": r"C:\Windows\System32\gdi32.dll",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704147400000,
                        "hostname": "WEB-01",
                        "object": "PROCESS",
                        "action": "TERMINATE",
                        "objectID": "oid-host",
                        "pid": 2001,
                        "principal": "SYSTEM",
                        "properties": {
                            "image_path": r"C:\Windows\ADFS\HostSvc.exe",
                        },
                    }
                ),
            ]
            (host_dir / "ecar.json").write_text("\n".join(lines) + "\n", encoding="utf-8")
            idx = {
                f"pr-{i}": {"filepath": "data/WEB-01.example.local/ecar.json", "linenumber": i}
                for i in range(1, len(lines) + 1)
            }
            idx_path = root / "Label_Index.json"
            idx_path.write_text(json.dumps(idx), encoding="utf-8")

            baseline = CrossScenarioBaseline(num_online_scenarios=1)
            graph = ScenarioEntityGraph.build(
                scenario_name="test-scen",
                index_path=idx_path,
                data_dir=data_dir,
                baseline=baseline,
            )
            self.assertEqual(len(graph.clusters), 1)
            ev_set = set(graph.clusters[0].event_ids)
            for keep_id in ("pr-1", "pr-2", "pr-3", "pr-4", "pr-5", "pr-6", "pr-7", "pr-8", "pr-10"):
                self.assertIn(keep_id, ev_set)
            self.assertNotIn("pr-9", ev_set)

    def test_cross_scenario_df_preserves_shared_attack_and_filters_background(self) -> None:
        b = CrossScenarioBaseline(num_online_scenarios=21, num_prior_scenarios=3)
        h_bg = hash_template("bg-tpl")
        h_shared_atk = hash_template("atk-tpl")
        h_freq_unique = hash_template("unique-freq-atk")
        b.online_df[h_bg] = 10
        b.per_scenario_counts["s1"] = {h_bg: 2, h_shared_atk: 1, h_freq_unique: 15}
        b.online_df[h_shared_atk] = 2
        b.online_df[h_freq_unique] = 1
        b.template_families.update(dict.fromkeys((h_bg, h_shared_atk, h_freq_unique), "ecar"))
        b.family_scenario_counts["ecar"] = 21
        b.per_scenario_families["s1"] = {"ecar"}
        b.online_quiet_df[h_bg] = 10
        b.per_scenario_risky["s1"] = {h_shared_atk, h_freq_unique}
        self.assertGreater(b.novelty_score("s1", h_bg), 0.0)
        self.assertLess(b.novelty_score("s1", h_bg), b.novelty_score("s1", h_shared_atk))
        self.assertGreater(b.novelty_score("s1", h_shared_atk), 0.5)
        self.assertGreater(b.novelty_score("s1", h_freq_unique), 0.5)

    def test_shared_external_ip_does_not_merge_unrelated_processes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            h1 = data_dir / "H1.example.local"
            h2 = data_dir / "H2.example.local"
            h3 = data_dir / "H3.example.local"
            net = data_dir / "SENSOR-NET-01"
            for d in (h1, h2, h3, net):
                d.mkdir(parents=True)

            def _proc_and_flow(host: str, oid: str, img: str, dst_ip: str, ts_ms: int) -> list[str]:
                return [
                    json.dumps(
                        {
                            "timestamp_ms": ts_ms,
                            "hostname": host,
                            "object": "PROCESS",
                            "action": "CREATE",
                            "objectID": oid,
                            "pid": 100,
                            "principal": "alice",
                            "properties": {"image_path": img, "command_line": img},
                        }
                    ),
                    json.dumps(
                        {
                            "timestamp_ms": ts_ms + 1000,
                            "hostname": host,
                            "object": "FLOW",
                            "action": "CONNECT",
                            "actorID": oid,
                            "pid": 100,
                            "principal": "alice",
                            "properties": {
                                "image_path": img,
                                "src_ip": "10.0.0.10",
                                "src_port": 51000,
                                "dst_ip": dst_ip,
                                "dst_port": 443,
                                "direction": "OUTBOUND",
                            },
                        }
                    ),
                ]

            (h1 / "ecar.json").write_text(
                "\n".join(_proc_and_flow("H1", "o1", r"C:\Apps\a.exe", "93.184.220.29", 1704100000000)) + "\n",
                encoding="utf-8",
            )
            (h2 / "ecar.json").write_text(
                "\n".join(_proc_and_flow("H2", "o2", r"C:\Apps\b.exe", "93.184.220.29", 1704100000000)) + "\n",
                encoding="utf-8",
            )
            (h3 / "ecar.json").write_text(
                "\n".join(_proc_and_flow("H3", "o3", r"C:\Apps\c.exe", "93.184.220.29", 1704100000000)) + "\n",
                encoding="utf-8",
            )
            (net / "ssl.json").write_text(
                json.dumps(
                    {
                        "ts": 1704100001.5,
                        "uid": "CZ1",
                        "id.orig_h": "10.0.0.99",
                        "id.orig_p": 55555,
                        "id.resp_h": "93.184.220.29",
                        "id.resp_p": 443,
                        "server_name": "cdn.example.net",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            idx = {
                "p1": {"filepath": "data/H1.example.local/ecar.json", "linenumber": 1},
                "p2": {"filepath": "data/H1.example.local/ecar.json", "linenumber": 2},
                "p3": {"filepath": "data/H2.example.local/ecar.json", "linenumber": 1},
                "p4": {"filepath": "data/H2.example.local/ecar.json", "linenumber": 2},
                "p5": {"filepath": "data/H3.example.local/ecar.json", "linenumber": 1},
                "p6": {"filepath": "data/H3.example.local/ecar.json", "linenumber": 2},
                "z1": {"filepath": "data/SENSOR-NET-01/ssl.json", "linenumber": 1},
            }
            idx_path = root / "Label_Index.json"
            idx_path.write_text(json.dumps(idx), encoding="utf-8")

            graph = ScenarioEntityGraph.build(
                scenario_name="s",
                index_path=idx_path,
                data_dir=data_dir,
                baseline=CrossScenarioBaseline(num_online_scenarios=1),
            )
            max_hosts = max(len(c.hosts) for c in graph.clusters)
            self.assertEqual(max_hosts, 1)

    def test_interactive_windows_powershell_does_not_merge_benign_children(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            hdir = data_dir / "WKS-01.example.local"
            hdir.mkdir(parents=True)
            lines = [
                json.dumps(
                    {
                        "timestamp_ms": 1704100000000,
                        "hostname": "WKS-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": "oid-ps",
                        "pid": 200,
                        "principal": "alice",
                        "properties": {
                            "image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                            "parent_image_path": r"C:\Windows\explorer.exe",
                            "command_line": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoExit",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704100010000,
                        "hostname": "WKS-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": "oid-git",
                        "actorID": "oid-ps",
                        "pid": 201,
                        "ppid": 200,
                        "principal": "alice",
                        "properties": {
                            "image_path": r"C:\Program Files\Git\cmd\git.exe",
                            "parent_image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                            "command_line": "git status",
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp_ms": 1704100020000,
                        "hostname": "WKS-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": "oid-k8s",
                        "actorID": "oid-ps",
                        "pid": 202,
                        "ppid": 200,
                        "principal": "alice",
                        "properties": {
                            "image_path": r"C:\Program Files\kubectl\kubectl.exe",
                            "parent_image_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                            "command_line": "kubectl get pods",
                        },
                    }
                ),
            ]
            (hdir / "ecar.json").write_text("\n".join(lines) + "\n", encoding="utf-8")
            idx = {f"p{i}": {"filepath": "data/WKS-01.example.local/ecar.json", "linenumber": i} for i in range(1, 4)}
            idx_path = root / "Label_Index.json"
            idx_path.write_text(json.dumps(idx), encoding="utf-8")

            graph = ScenarioEntityGraph.build(
                scenario_name="s",
                index_path=idx_path,
                data_dir=data_dir,
                baseline=CrossScenarioBaseline(num_online_scenarios=1),
            )
            self.assertGreaterEqual(len(graph.clusters), 2)
            for c in graph.clusters:
                self.assertLessEqual(len(c.process_keys), 1)

    def test_kerberoast_local_freq_and_high_signal_repeat_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            dc_dir = data_dir / "DC-01.example.local"
            dc_dir.mkdir(parents=True)

            def _ev_4769(ts: str, svc: str, ip: str, user: str) -> str:
                return (
                    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                    f'<System><EventID>4769</EventID><TimeCreated SystemTime="{ts}"/><Computer>DC-01</Computer></System>'
                    f'<EventData><Data Name="TargetUserName">{user}</Data>'
                    f'<Data Name="ServiceName">{svc}</Data>'
                    f'<Data Name="TicketEncryptionType">0x17</Data>'
                    f'<Data Name="IpAddress">{ip}</Data></EventData></Event>'
                )

            xml_events = [
                _ev_4769("2025-01-01T10:00:01Z", "common_svc", "10.0.0.10", "u1"),
                _ev_4769("2025-01-01T10:00:02Z", "common_svc", "10.0.0.11", "u2"),
                _ev_4769("2025-01-01T10:00:03Z", "rare_sql_svc", "10.0.0.20", "attacker"),
            ]
            (dc_dir / "windows_event_security.xml").write_text(
                "<Events>\n" + "\n".join(xml_events) + "\n</Events>",
                encoding="utf-8",
            )
            ecar_lines = [
                json.dumps(
                    {
                        "timestamp_ms": 1735725610000 + i * 60000,
                        "hostname": "DC-01",
                        "object": "PROCESS",
                        "action": "CREATE",
                        "objectID": f"oid-r{i}",
                        "pid": 900 + i,
                        "principal": "attacker",
                        "properties": {
                            "image_path": r"C:\Windows\System32\wevtutil.exe",
                            "command_line": f"wevtutil.exe cl Security {i}",
                        },
                    }
                )
                for i in range(3)
            ]
            (dc_dir / "ecar.json").write_text("\n".join(ecar_lines) + "\n", encoding="utf-8")
            idx = {
                "k1": {"filepath": "data/DC-01.example.local/windows_event_security.xml", "linenumber": 1},
                "k2": {"filepath": "data/DC-01.example.local/windows_event_security.xml", "linenumber": 2},
                "k3": {"filepath": "data/DC-01.example.local/windows_event_security.xml", "linenumber": 3},
                "e1": {"filepath": "data/DC-01.example.local/ecar.json", "linenumber": 1},
                "e2": {"filepath": "data/DC-01.example.local/ecar.json", "linenumber": 2},
                "e3": {"filepath": "data/DC-01.example.local/ecar.json", "linenumber": 3},
            }
            idx_path = root / "Label_Index.json"
            idx_path.write_text(json.dumps(idx), encoding="utf-8")

            graph = ScenarioEntityGraph.build(
                scenario_name="s",
                index_path=idx_path,
                data_dir=data_dir,
                baseline=CrossScenarioBaseline(num_online_scenarios=1),
            )
            self.assertNotIn("k1", graph.rule_hits_by_id)
            self.assertNotIn("k2", graph.rule_hits_by_id)
            self.assertIn("k3", graph.rule_hits_by_id)
            self.assertGreaterEqual(graph.rule_hits_by_id["k3"][0].score, 0.90)
            merged_e = [c for c in graph.clusters if "e1" in c.event_ids]
            self.assertEqual(len(merged_e), 1)
            self.assertTrue({"e1", "e2", "e3"}.issubset(set(merged_e[0].event_ids)))
            self.assertEqual(merged_e[0].repeat_count, 3)


if __name__ == "__main__":
    unittest.main()
