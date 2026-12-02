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
        b.online_df[h_bg] = 10
        b.per_scenario_counts["s1"] = {h_bg: 2, h_shared_atk: 1}
        b.online_df[h_shared_atk] = 2
        self.assertEqual(b.novelty_score("s1", h_bg), 0.0)
        self.assertGreater(b.novelty_score("s1", h_shared_atk), 0.5)


if __name__ == "__main__":
    unittest.main()
