import gzip
import json
import time

import pytest

from submission_agent.detectors.universal_rules import evaluate_universal_rules
from submission_agent.graph import ScenarioEntityGraph
from submission_agent.novelty import CrossScenarioBaseline, build_template_key, hash_template
from submission_agent.novelty.baseline import ScenarioTemplateScan, build_and_save_a_board_prior
from submission_agent.novelty.templates import ip_class, normalize_text
from submission_agent.schema import NormalizedEvent


def scene(tmp_path, name, files):
    root = tmp_path / name
    data = root / "data"
    data.mkdir(parents=True)
    index = {}
    for path, rows in files.items():
        target = data / path
        target.parent.mkdir(parents=True, exist_ok=True)
        lines = []
        for number, (pid, row) in enumerate(rows, 1):
            index[pid] = {"filepath": f"data/{path}", "linenumber": number}
            lines.append(json.dumps(row) if isinstance(row, dict) else row)
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    index_path = root / "Label_Index.json"
    index_path.write_text(json.dumps(index), encoding="utf-8")
    return name, index_path, data


def conn(size, port=443, dest="203.0.113.17", ts=1_700_000_000):
    return {"ts": ts, "uid": f"C{ts}", "id.orig_h": "10.2.0.8", "id.orig_p": 4567,
            "id.resp_h": dest, "id.resp_p": port, "orig_bytes": size}


def parsed_conn(size, dest="203.0.113.17", port="443"):
    return NormalizedEvent("conn", "conn.json", 1, "zeek_conn", event_type="zeek:conn",
                           src_ip="10.2.0.8", src_port="4567", dst_ip=dest, dst_port=port,
                           extra={"orig_bytes": size})


def proc(oid, image, *, sec=0):
    return {"timestamp_ms": 1_700_000_000_000 + sec * 1000, "hostname": "Desk",
            "principal": "Mia", "object": "PROCESS", "action": "CREATE", "objectID": oid,
            "properties": {"image_path": image, "command_line": image}}


def flow(dest="203.0.113.17", src="10.2.0.8"):
    return {"timestamp_ms": 1_700_000_000_000, "hostname": "Desk", "principal": "Mia",
            "object": "FLOW", "action": "CONNECT", "actorID": "p",
            "properties": {"src_ip": src, "src_port": "4567", "dst_ip": dest, "dst_port": "443",
                           "direction": "OUTBOUND"}}


def session_certificate():
    return {"ts": 1_700_000_001, "conn_uids": ["C1700000000"], "id": "cert",
            "certificate.subject": "CN=203.0.113.17", "certificate.issuer": "CN=203.0.113.17"}


def graph_of(s, baseline):
    return ScenarioEntityGraph.build(scenario_name=s[0], index_path=s[1], data_dir=s[2], baseline=baseline)


def test_ip_classes_cover_simulated_networks_and_managed_assets():
    for ip in ("192.0.2.6", "198.51.100.2", "203.0.113.44", "198.18.0.1", "198.19.255.254"):
        assert ip_class(ip) == "ext"
        assert ip_class(ip, managed_assets={ip}) == "int"
    for ip in ("10.0.0.1", "172.17.0.1", "192.168.2.1", "100.64.0.1", "100.127.255.254",
               "169.254.8.2", "127.0.0.1", "::1", "fe80::2", "::ffff:100.64.0.1"):
        assert ip_class(ip) == "int"


def test_text_normalization_masks_only_identity_contexts():
    cmd = r'C:\Windows\System32\net.exe --host win --user net \\win\share C:\Users\net\out'
    normalized = normalize_text(cmd, host="win", user="net")
    assert "c:/windows/system32/net.exe" in normalized
    assert "--host <h> --user <u>" in normalized
    assert "//<h>/share" in normalized and "/users/<u>/out" in normalized


def test_zeek_byte_boundaries_and_malformed_values_match_exfil_rule():
    keys = [build_template_key(parsed_conn(n)) for n in (499999, "500000", 4999999, "5000000")]
    assert keys[0] and keys[1] and keys[3]
    assert len(set(keys)) == 3 and keys[1] == keys[2]
    for value in ("-", None, "n/a", [], float("nan"), float("inf")):
        assert build_template_key(parsed_conn(value)) == keys[0]
        assert not evaluate_universal_rules(parsed_conn(value))
    assert not evaluate_universal_rules(parsed_conn(4_999_999))
    assert [h.rule_id for h in evaluate_universal_rules(parsed_conn(5_000_000))] == ["EXFIL_LARGE_EXT_UPLOAD"]


def test_eligible_denominator_tracks_available_family_even_without_this_record_type(tmp_path):
    first = scene(tmp_path, "first", {"probe/conn.json": [("up", conn(6_000_000))]})
    other = scene(tmp_path, "dns-only", {"probe/dns.json": [("dns", {"ts": 42, "uid": "D", "query": "a.test"})]})
    endpoint = scene(tmp_path, "endpoint-only", {"desk/ecar.json": [("p", proc("p", "/usr/bin/tool"))]})
    b = CrossScenarioBaseline.build([first, other, endpoint], use_prior=False, max_workers=1)
    h = hash_template(build_template_key(parsed_conn(6_000_000)))
    evidence = b.background_evidence("first", h)
    assert (evidence.family, evidence.n_eligible, evidence.raw_df, evidence.d_quiet) == ("zeek", 1, 0, 0)
    assert evidence.p_bg == pytest.approx(1 / 3)


@pytest.mark.parametrize("n", [1, 3, 4, 6, 12])
def test_quiet_votes_reduce_benign_evidence_and_preserve_corroborated_upload(tmp_path, n):
    scenes = []
    for i in range(n):
        scenes.append(scene(tmp_path, f"s{i}", {
            "Desk/ecar.json": [("p", proc("p", "/opt/tool")), ("f", flow())],
            "RenamedTap/conn.json": [("up", conn(6_000_000)), ("routine", conn(256, 80, ts=1_700_000_005))],
            "RenamedTap/x509.json": [("cert", session_certificate())],
        }))
    b = CrossScenarioBaseline.build(scenes, use_prior=False, max_workers=1)
    up_hash = hash_template(build_template_key(parsed_conn(6_000_000)))
    benign_hash = hash_template(build_template_key(parsed_conn(256, port="80")))
    b.num_prior_scenarios = 3
    b.prior_df[up_hash] = 2
    b.prior_df[benign_hash] = 2
    b.prior_weight = 1
    up = b.background_evidence("s0", up_hash)
    ordinary = b.background_evidence("s0", benign_hash)
    assert (up.n_eligible, up.raw_df, up.d_quiet) == (n - 1, n - 1, 0)
    assert (ordinary.raw_df, ordinary.d_quiet) == (n - 1, n - 1)
    assert up.p_bg == pytest.approx((1 + 2 / 3) / (n + 2))
    if n > 1:
        assert b.novelty_score("s0", up_hash) > b.novelty_score("s0", benign_hash)
    graph = graph_of(scenes[0], b)
    assert "EXFIL_LARGE_EXT_UPLOAD" in {h.rule_id for h in graph.rule_hits_by_id["up"]}
    assert graph.sensor_hosts == {"renamedtap"}
    cluster = next(c for c in graph.clusters if "up" in c.event_ids)
    assert cluster.hosts == ["desk"]


def test_local_rule_burst_still_casts_a_quiet_vote(tmp_path):
    s = scene(tmp_path, "burst", {"probe/conn.json": [
        (f"up{i}", conn(6_000_000, ts=1_700_000_000 + i)) for i in range(3)
    ]})
    b = CrossScenarioBaseline.build([s], use_prior=False, max_workers=1)
    evidence = b.background_evidence("unscanned", hash_template(build_template_key(parsed_conn(6_000_000))))
    assert (evidence.n_eligible, evidence.raw_df, evidence.d_quiet) == (1, 1, 1)


def test_duplicate_process_telemetry_needs_independent_strong_rule(tmp_path):
    weak = proc("p", "/tmp/job")
    weak["pid"] = 71
    module = {"timestamp_ms": 1_700_000_001_000, "hostname": "Desk", "pid": 71,
              "object": "MODULE", "action": "LOAD", "actorID": "p",
              "properties": {"module_path": r"C:\Temp\addon.dll"}}
    xml = ('<Event><System><EventID>1</EventID><Computer>Desk</Computer>'
           '<TimeCreated SystemTime="2023-11-14T22:13:20Z"/></System><EventData>'
           '<Data Name="ProcessId">71</Data><Data Name="Image">/tmp/job</Data></EventData></Event>')
    files = {"desk/ecar.json": [("weak", weak), ("module", module)], "desk/sysmon.xml": [("copy", xml)]}
    routine = [scene(tmp_path, f"routine{i}", files) for i in range(5)]
    linked = proc("p", "/tmp/job")
    linked["pid"] = 71
    linked["properties"]["command_line"] = "history -c"  # non-suppressible, exactly 0.88
    attack = scene(tmp_path, "linked", {**files, "desk/ecar.json": [("module", module), ("strong", linked)]})
    b = CrossScenarioBaseline.build([*routine, attack], use_prior=False, max_workers=1)
    assert not b.per_scenario_protected_ids["routine0"]
    assert b.per_scenario_protected_ids["linked"] == {"strong", "module", "copy"}
    assert not graph_of(routine[0], b).rule_hits_by_id
    assert "module" in graph_of(attack, b).rule_hits_by_id


def test_novelty_for_rare_reuse_and_prevalent_quiet_templates():
    for total, occurrences in [(21, n) for n in (1, 2, 3, 4, 6, 15, 21)] + [(3, 3)]:
        b = CrossScenarioBaseline.from_prior(use_prior=False)
        for i in range(total):
            scan = ScenarioTemplateScan(str(i), families={"ecar"})
            if i < occurrences:
                scan.counts["template"] = 1
                scan.template_families["template"] = "ecar"
            b.add_scan(scan)
        score = b.novelty_score("0", "template")
        if total == 21 and occurrences <= 6:
            assert 0.55 <= score <= 0.95
        else:
            assert score == 0


def test_late_endpoint_identity_overrides_synthetic_external_range(tmp_path):
    s = scene(tmp_path, "inventory", {
        "aaa/conn.json": [("wire", conn(6_000_000, dest="198.18.1.9"))],
        "zzz/ecar.json": [("f", flow(dest="10.0.0.5", src="198.18.1.9"))],
    })
    b = CrossScenarioBaseline.build([s], use_prior=False, max_workers=1)
    graph = graph_of(s, b)
    assert "198.18.1.9" in graph.managed_assets
    assert not graph.rule_hits_by_id.get("wire")
    external_hash = hash_template(build_template_key(parsed_conn(6_000_000, dest="198.18.1.9")))
    assert external_hash not in b.per_scenario_counts["inventory"]


def test_out_of_order_module_uses_owning_image_for_sideload_and_card(tmp_path):
    dll = r"C:\Users\mia\AppData\Local\Vendor\alpha.dll"
    records = []
    for owner in ("bundled", "unrelated"):
        records.append((owner + "-load", {
            "timestamp_ms": 1_700_000_001_000, "hostname": "Desk", "principal": "Mia",
            "object": "MODULE", "action": "LOAD", "actorID": owner, "properties": {"module_path": dll},
        }))
    own_image = r"C:\Users\mia\AppData\Local\Vendor\viewer.exe"
    other_image = r"C:\Program Files\Other\editor.exe"
    records.extend([("own", proc("bundled", own_image)), ("other", proc("unrelated", other_image))])
    s = scene(tmp_path, "s", {"Desk/ecar.json": records})
    b = CrossScenarioBaseline.build([s], use_prior=False, max_workers=1)
    graph = graph_of(s, b)
    assert graph.events["bundled-load"].image_path == own_image
    assert graph.events["unrelated-load"].image_path == other_image
    assert not graph.rule_hits_by_id.get("bundled-load")
    assert {h.rule_id for h in graph.rule_hits_by_id["unrelated-load"]} == {"EVASION_USER_PATH_DLL_LOAD"}
    cluster = next(c for c in graph.clusters if "unrelated-load" in c.event_ids)
    assert cluster.users == ["Mia"] and "Mia" in cluster.card_summary
    assert "2023-11-14T22:13:20Z" in cluster.card_summary and "2023-11-14T22:13:21Z" in cluster.card_summary
    assert "procs=1" in cluster.card_summary and "EVASION_USER_PATH_DLL_LOAD" in cluster.card_summary


def test_prior_version_and_exclusion_of_labelled_ids(tmp_path):
    s = scene(tmp_path, "training", {"probe/conn.json": [
        ("gold", conn(6_000_000)), ("bg", conn(150, 80)), ("ta", conn(800_000)), ("step", conn(250, 8443))
    ]})
    (s[1].parent / "Label.json").write_text(json.dumps({"physical_id_set": ["gold"], "ta_physical_ids": {"TA0010": ["ta"]}, "storyline_attack_steps": {"S1": ["step"]}}), encoding="utf-8")
    path = tmp_path / "prior.gz"
    build_and_save_a_board_prior(tmp_path, path)
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        payload = json.load(handle)
    assert payload.get("template_version") == 2
    assert hash_template(build_template_key(parsed_conn(6_000_000))) not in payload["df"]
    assert hash_template(build_template_key(parsed_conn(150, port="80"))) in payload["df"]
    assert hash_template(build_template_key(parsed_conn(800_000))) not in payload["df"]
    assert hash_template(build_template_key(parsed_conn(250, port="8443"))) not in payload["df"]
    payload["template_version"] = 1
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        json.dump(payload, handle)
    b = CrossScenarioBaseline.build([], prior_path=path)
    assert b.num_prior_scenarios == 0 and b.prior_weight == 0


def test_partial_scans_exclude_interrupted_and_all_unreadable_but_keep_valid_records(tmp_path):
    valid = scene(tmp_path, "mixed", {"probe/conn.json": [("up", conn(6_000_000)), ("bad", "{")]})
    bad = scene(tmp_path, "bad", {"probe/conn.json": [("broken", "{")]})
    b = CrossScenarioBaseline.build([valid, bad], use_prior=False, max_workers=1)
    assert b.num_online_scenarios == 1 and set(b.scan_failures) == {"bad"}
    assert b.scan_coverage["mixed"].skipped_records == 1
    expired = CrossScenarioBaseline.build([valid], use_prior=False, max_workers=1, deadline=time.monotonic() - 1)
    assert expired.num_online_scenarios == 0 and expired.scan_coverage["mixed"].truncated_by_deadline


def test_corroborated_hit_survives_other_scenes_quiet_uploads(tmp_path):
    local = scene(tmp_path, "linked", {
        "desk/ecar.json": [("image", proc("p", "/opt/transfer")), ("flow", flow())],
        "tap/conn.json": [("up", conn(6_000_000))],
        "tap/x509.json": [("cert", session_certificate())],
    })
    routine = [scene(tmp_path, f"routine{i}", {"tap/conn.json": [("up", conn(6_000_000))]})
               for i in range(8)]
    b = CrossScenarioBaseline.build([local, *routine], use_prior=False, max_workers=1)
    evidence = b.background_evidence("linked", hash_template(build_template_key(parsed_conn(6_000_000))))
    assert evidence.d_quiet == 8 and evidence.p_bg == pytest.approx(0.9)
    linked_score = graph_of(local, b).rule_hits_by_id["up"][0].score
    assert linked_score >= 0.84
    assert "up" not in graph_of(routine[0], b).rule_hits_by_id


def test_endpoint_and_wire_flow_match_only_protects_a_non_background_template(tmp_path):
    linked = scene(tmp_path, "linked", {"desk/ecar.json": [("flow", flow())],
                                         "tap/conn.json": [("up", conn(6_000_000))]})
    routine = [scene(tmp_path, f"routine{i}", {"tap/conn.json": [("up", conn(6_000_000))]})
               for i in range(3)]
    rare = CrossScenarioBaseline.build([linked], use_prior=False, max_workers=1)
    assert "up" in rare.per_scenario_protected_ids["linked"]
    common = CrossScenarioBaseline.build([linked, *routine], use_prior=False, max_workers=1)
    assert "up" not in common.per_scenario_protected_ids["linked"]
    assert "up" not in graph_of(linked, common).rule_hits_by_id


def test_small_cohort_distinguishes_prior_only_and_unseen_images():
    b = CrossScenarioBaseline(num_prior_scenarios=3, prior_image_df={"known": 1})
    for name in ("self", "peer1", "peer2"):
        b.add_scan(ScenarioTemplateScan(name, families={"ecar"}))
    assert b.is_novel_image("self", "unknown")
    assert not b.is_novel_image("self", "known")
    b.prior_weight = 0
    assert b.is_novel_image("self", "known")


def test_zero_weight_prior_keeps_local_fallback_without_eligible_peers():
    b = CrossScenarioBaseline(num_prior_scenarios=3, prior_df={"seen": 2}, prior_weight=0)
    assert b.novelty_score("self", "seen") == b.novelty_score("self", "unseen")


def test_partial_quiet_evidence_at_one_half_reduces_an_isolated_rule(tmp_path):
    local, peer, absent = [scene(tmp_path, name, {"tap/conn.json": [("c", conn(size))]})
                           for name, size in (("self", 6_000_000), ("peer", 6_000_000), ("absent", 256))]
    b = CrossScenarioBaseline.build([local, peer, absent], use_prior=False, max_workers=1)
    hit, = graph_of(local, b).rule_hits_by_id["c"]
    assert 0 < hit.score < 0.84


@pytest.mark.parametrize("prescanned", [False, True])
def test_unattributed_share_document_names_do_not_each_start_a_cluster(tmp_path, prescanned):
    def touch(name, share="Finance", directory="desk-1", action="WRITE", actor=""):
        return {"hostname": "files", "object": "FILE", "action": action, "actorID": actor,
                "properties": {"file_path": rf"\\files\{share}\{directory}\{name}.xlsx"}}

    names = ("budget", "orders", "travel", "staff", "quotes", "invoices", "outlook", "goals")
    repeated = [(n, touch(n)) for n in names]
    deletions = [(f"del-{n}", touch(n, action="DELETE")) for n in names]
    singles = [("other-share", touch("budget", share="Projects")), ("other-dir", touch("memo", directory="desk-2")),
               ("attributed", touch("receipts", actor="proc1"))]
    singles.extend((f"sparse-{n}", touch(n, directory="archive")) for n in names[:4])
    local = scene(tmp_path, "local", {"files/ecar.json": repeated + deletions + singles})
    peers = [scene(tmp_path, f"peer{i}", {"files/ecar.json": [("p", proc("p", "/opt/tool"))]}) for i in range(2)]
    b = CrossScenarioBaseline.build([*peers, local] if prescanned else peers, use_prior=False, max_workers=1)
    graph = graph_of(local, b)
    assert set(graph.novelty_scores) == {pid for pid, _ in deletions + singles}
    assert all(pid in graph.events for pid, _ in repeated)


def test_sysmon_id_and_network_stream_are_not_separate_eligible_families(tmp_path):
    first = scene(tmp_path, "open", {"desk/sysmon.xml": [("o",
        "<Event><System><EventID>10</EventID></System><EventData>"
        '<Data Name="TargetImage">target.exe</Data></EventData></Event>')]})
    other = scene(tmp_path, "terminations", {"desk/sysmon.xml": [("t",
        "<Event><System><EventID>5</EventID></System></Event>")]})
    network = scene(tmp_path, "network", {"tap/conn.json": [("c", conn(500))]})
    b = CrossScenarioBaseline.build([first, other, network], use_prior=False, max_workers=1)
    tpl = next(iter(b.per_scenario_counts["open"]))
    assert b.family_scenario_counts["sysmon"] == 2
    assert b.background_evidence("open", tpl).n_eligible == 1


def test_distinct_appdata_apps_and_pid_only_module_resolution(tmp_path):
    image = r"C:\Users\mia\AppData\Local\Programs\Reader\viewer.exe"
    dll = r"C:\Users\mia\AppData\Local\Programs\Other\addon.dll"
    create = proc("p", image)
    create["pid"] = 45
    s = scene(tmp_path, "pid", {"Desk/ecar.json": [
        ("load", {"timestamp_ms": 1_700_000_001_000, "hostname": "Desk", "pid": 45,
                  "object": "MODULE", "action": "LOAD", "properties": {"module_path": dll}}),
        ("proc", create),
    ]})
    b = CrossScenarioBaseline.build([s], use_prior=False, max_workers=1)
    graph = graph_of(s, b)
    assert graph.events["load"].image_path == image
    assert [h.rule_id for h in graph.rule_hits_by_id["load"]] == ["EVASION_USER_PATH_DLL_LOAD"]
