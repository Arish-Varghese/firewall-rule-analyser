"""Small FortiGate backups for domain isolation, service unions and explicit final denies."""

import csv
import io
from dataclasses import replace
from textwrap import dedent

import pytest

from dashboard.app import app, run_pipeline
from engine.anomaly_detector import compare_rule_matches, detect_anomalies
from engine.fortigate_match import service_relation
from engine.interval import Relation
from engine.recommender import recommend
from engine.vuln_scanner import scan
from lab.run_traffic_tests import TrafficFlow, run_traffic_verification, simulate_packet
from parsers import fortigate
from schema.rule import ServiceTerm


def policy(policy_id=151, *, action="accept", src="lan", dst="vpn", source="all",
           services='"HTTPS" "DNS"', extra=""):
    return dedent(f"""\
        edit {policy_id}
            set srcintf "{src}"
            set dstintf "{dst}"
            set srcaddr "{source}"
            set dstaddr "all"
            set service {services}
            set action {action}
            set schedule "always"
            set logtraffic all
            {extra}
        next
    """)


def policies(*entries):
    return "config firewall policy\n" + "".join(entries) + "end\n"


def domain(name, config):
    return f'config vdom\nedit "{name}"\n{config}next\nend\n'


def write(tmp_path, config):
    path = tmp_path / "sample.conf"
    path.write_text(config, encoding="utf-8")
    return path


FLOW = TrafficFlow("unit", "services", "lan->vpn", "192.0.2.11", "198.51.100.10",
                   "TCP", 443, "PASS", "Test client", src_port=5000)


def test_narrow_port_range_advice_tracks_the_scanner_threshold(tmp_path):
    services = dedent("""\
        config firewall service custom
            edit "App range"
                set tcp-portrange 20000-20998
            next
            edit "Extra port"
                set tcp-portrange 20999
            next
        end
    """)
    path = write(tmp_path, services + policies(policy(41, services='"App range"'),
                                               policy(82, services='"App range" "Extra port"')))
    report = run_pipeline(path, path.name)
    finding, = [f for f in report["vulnerabilities"] if f["id"] == "VULN_BROAD_PORT_RANGE"]
    action, = [a for a in report["recommendations"]["actions"] if a["action_type"] == "NARROW_PORT_RANGE"]
    assert action["target_rule"] == finding["rule_position"] == 82
    assert action["reason"] == finding["remediation"] and action["approval_required"]
    proposed = {r["policy_id"]: r for r in report["recommendations"]["proposed_rules"]}
    for original in report["rules"]:
        assert proposed[original["policy_id"]]["services"] == original["services"]


def test_service_list_is_one_policy_and_keeps_transport_pairs(tmp_path):
    path = write(tmp_path, policies(policy()))
    rule, = fortigate.parse(path)
    assert rule.policy_id == 151
    assert rule.service_names == ("HTTPS", "DNS")
    for proto, port, expected in (("TCP", 443, "PASS"), ("TCP", 53, "PASS"),
                                  ("UDP", 53, "PASS"), ("UDP", 443, "BLOCK")):
        assert simulate_packet([rule], replace(FLOW, proto=proto, dst_port=port))[0] == expected
    report = run_pipeline(path, path.name)
    assert report["vdom"] == "root" and len(report["rules"]) == 1
    assert report["policy_checks"][0]["category"] == "project_policy"
    assert not any(f["id"] == "VULN_MISSING_DEFAULT_DENY" for f in report["vulnerabilities"])


def test_nested_service_groups_and_source_port_ranges(tmp_path):
    objects = dedent("""\
        config firewall service custom
            edit "Example Service"
                set tcp-portrange 443:5000-5010 8080:6000
                set udp-portrange 53
            next
        end
        config firewall service group
            edit "inner"
                set member "Example Service"
            next
            edit "outer"
                set member "inner" "TELNET"
            next
        end
    """)
    path = write(tmp_path, objects + policies(policy(20, services='"outer"'),
                                               policy(11, services='"Example Service"')))
    broad, narrow = fortigate.parse(path)
    assert compare_rule_matches(narrow, broad) == Relation.SUBSET
    assert simulate_packet([broad], FLOW)[0] == "PASS"
    assert simulate_packet([broad], replace(FLOW, dst_port=8080))[0] == "BLOCK"
    assert simulate_packet([broad], replace(FLOW, src_port=6000, dst_port=8080))[0] == "PASS"
    assert simulate_packet([broad], replace(FLOW, proto="UDP", dst_port=443))[0] == "BLOCK"
    findings = scan([broad, narrow])
    assert [f["rule_position"] for f in findings if f["id"] == "VULN_CLEARTEXT_TELNET"] == [20]
    result = recommend([broad, narrow])
    assert {a["action_type"] for a in result["actions"] if a["target_rule"] == 20} == {"REVIEW_CLEARTEXT_SERVICE"}
    assert result["diff"][0]["original_position"] == 1
    assert result["diff"][0]["change_type"] == "UNCHANGED"
    assert result["diff"][1]["change_type"] == "UNCHANGED"
    assert result["proposed_rules"][1].policy_id == 11


MIXED_SERVICE_OBJECTS = dedent("""\
    config firewall service custom
        edit "Collector"
            set fqdn "collector.example"
            set udp-portrange 8082
        next
        edit "Legacy maintenance"
            set tcp-portrange 21-23:5000
        next
        edit "Site only"
            set iprange 192.0.2.4-192.0.2.8
            set protocol IP
            set protocol-number 0
        next
    end
    config firewall service group
        edit "Operations"
            set member "Collector" "Legacy maintenance"
        next
        edit "Combined"
            set member "Operations" "Legacy maintenance"
        next
    end
""")


def test_nested_mixed_services_generate_one_review_per_known_cleartext_service(tmp_path):
    path = write(tmp_path, domain("branch", MIXED_SERVICE_OBJECTS + policies(
        policy(705, services='"Combined"'))))
    report = run_pipeline(path, path.name)
    assert report["limited_policy_ids"] == [705]
    assert "UDP/8082 (restricted by hostname)" in report["rules"][0]["service_summary"]
    cleartext = [f["id"] for f in report["vulnerabilities"] if f["id"].startswith("VULN_CLEARTEXT")]
    assert sorted(cleartext) == ["VULN_CLEARTEXT_FTP", "VULN_CLEARTEXT_TELNET"]
    reviews = [a for a in report["recommendations"]["actions"] if a["action_type"] == "REVIEW_CLEARTEXT_SERVICE"]
    assert [a["target_rule"] for a in reviews] == [705, 705]
    for name in ("FTP", "TELNET"):
        assert sum(name in a["reason"] for a in reviews) == 1
    rules = fortigate.parse(path)
    assert simulate_packet(rules, replace(FLOW, dst_port=23))[0] == "PASS"
    assert simulate_packet(rules, replace(FLOW, src_port=5001, dst_port=23))[0] == "BLOCK"
    assert simulate_packet(rules, replace(FLOW, proto="UDP", dst_port=8082))[0] == "UNMEASURED"


@pytest.mark.parametrize("services,expected,decision", [
    ('"Collector"', set(), "BLOCK"),
    ('"Site only"', set(), "UNMEASURED"),
    ('"Collector" "TELNET"', {"TELNET"}, "PASS"),
    ('"Site only" "FTP"', {"FTP"}, "UNMEASURED"),
])
def test_direct_service_list_uses_only_independently_matching_members(tmp_path, services, expected, decision):
    path = write(tmp_path, MIXED_SERVICE_OBJECTS + policies(policy(87, services=services)))
    rules = fortigate.parse(path)
    findings = scan(rules)
    cleartext = {f["id"].removeprefix("VULN_CLEARTEXT_") for f in findings if f["id"].startswith("VULN_CLEARTEXT_")}
    assert cleartext == expected
    assert not any(f["id"] in ("VULN_BROAD_PORT_RANGE", "VULN_ANY_ANY_ALLOW") for f in findings)
    assert simulate_packet(rules, replace(FLOW, dst_port=23))[0] == decision


@pytest.mark.parametrize("extra", ['set schedule "Office hours"', 'set users "Staff"', 'set service-negate enable'])
def test_policy_wide_limit_still_applies_to_all_group_members(tmp_path, extra):
    path = write(tmp_path, MIXED_SERVICE_OBJECTS + policies(policy(88, services='"Operations"', extra=extra)))
    result = recommend(fortigate.parse(path))
    assert not any(a["action_type"] == "REVIEW_CLEARTEXT_SERVICE" for a in result["actions"])


def test_unrestricted_wildcard_covers_every_member_of_mixed_group(tmp_path):
    path = write(tmp_path, MIXED_SERVICE_OBJECTS + policies(policy(19, services='"Collector" "ALL"')))
    rule, = fortigate.parse(path)
    assert rule.services == (ServiceTerm("any"),) and not rule.match_limits
    assert any(f["id"] == "VULN_ANY_ANY_ALLOW" for f in scan([rule]))


def scoped_objects(subnet, port):
    return dedent(f"""\
        config firewall address
            edit "Office"
                set subnet {subnet} 255.255.255.0
            next
        end
        config firewall service custom
            edit "Office service"
                set tcp-portrange {port}
            next
        end
    """)


def test_repeated_vdom_sections_and_independent_objects(tmp_path):
    entry = policies(policy(151, source="Office", services='"Office service"'))
    path = write(tmp_path, domain("one", scoped_objects("192.0.2.0", 443))
                 + domain("two", scoped_objects("198.51.100.0", 8443) + entry)
                 + domain("one", entry))
    with pytest.raises(ValueError, match="Select a VDOM"):
        fortigate.parse(path)
    one, = fortigate.parse(path, "one")
    two, = fortigate.parse(path, "two")
    assert one.position == two.position == 151
    assert (one.source, one.dst_port) == ("192.0.2.0/24", "443")
    assert (two.source, two.dst_port) == ("198.51.100.0/24", "8443")
    assert compare_rule_matches(one, two) == Relation.DISJOINT
    with pytest.raises(ValueError, match="one FortiGate VDOM"):
        detect_anomalies([one, two])
    assert run_traffic_verification(path, [FLOW], vdom="one")[0]["before_decision"] == "PASS"
    assert run_traffic_verification(path, [FLOW], vdom="two")[0]["before_decision"] == "BLOCK"


def test_shared_service_group_can_be_overridden_in_one_domain(tmp_path):
    group = 'config firewall service group\nedit "Office service"\nset member "DNS"\nnext\nend\n'
    shared = "config global\n" + group + "end\n"
    entry = policies(policy(151, services='"Office service"'))
    path = write(tmp_path, shared + domain("one", scoped_objects("192.0.2.0", 443) + entry)
                 + domain("two", entry))
    domains = fortigate.parse_domains(path)
    assert domains["one"].rules[0].services == (ServiceTerm("tcp", dst_port="443"),)
    assert domains["two"].rules[0].services == (ServiceTerm("tcp", dst_port="53"), ServiceTerm("udp", dst_port="53"))


def test_service_union_covers_both_source_and_destination_ranges():
    whole = (ServiceTerm("tcp", "5000-5003", "80-81"),)
    pieces = (ServiceTerm("tcp", "5000-5001", "80-81"), ServiceTerm("tcp", "5002-5003", "80"),
              ServiceTerm("tcp", "5002-5003", "81"))
    assert service_relation(whole, pieces) == Relation.EQUAL
    assert service_relation(pieces[:-1], whole) == Relation.SUBSET
    offset = (ServiceTerm("tcp", "5003-5004", "81-82"),)
    assert service_relation(whole, offset) == Relation.OVERLAP


def test_simulator_marks_unknown_objects_and_interfaces(tmp_path):
    objects = 'config firewall address\nedit "Cloud"\nset type fqdn\nset fqdn "app.example"\nnext\nend\n'
    path = write(tmp_path, objects + policies(policy(1, dst="any", source="Cloud"), policy(2, dst="any")))
    cloud, lan = fortigate.parse(path)
    assert simulate_packet([cloud, lan], FLOW)[0] == "UNMEASURED"
    assert simulate_packet([lan], replace(FLOW, interface="any"))[0] == "UNMEASURED"
    assert simulate_packet([lan], replace(FLOW, interface="lan"))[0] == "PASS"
    assert simulate_packet([lan], replace(FLOW, src_ip="2001:db8::1", dst_ip="2001:db8::2"))[0] == "BLOCK"


def test_address_groups_and_interface_alternatives(tmp_path):
    objects = scoped_objects("192.0.2.0", 443) + dedent("""\
        config firewall address
            edit "Range"
                set type iprange
                set start-ip 198.51.100.10
                set end-ip 198.51.100.15
            next
        end
        config firewall addrgrp
            edit "Both"
                set member "Office" "Range"
            next
        end
    """)
    wide = policy(1, source="Both", extra='set srcintf "lan" "dmz"')
    path = write(tmp_path, objects + policies(wide, policy(2, source="Office")))
    broad, narrow = fortigate.parse(path)
    assert compare_rule_matches(narrow, broad) == Relation.SUBSET
    assert simulate_packet([broad], replace(FLOW, src_ip="198.51.100.15", interface="dmz->vpn"))[0] == "PASS"
    assert simulate_packet([broad], replace(FLOW, src_ip="198.51.100.16"))[0] == "BLOCK"


def test_unresolved_service_only_blocks_its_own_report(tmp_path):
    good = domain("good", policies(policy(151)))
    bad = domain("bad", policies(policy(151, services='"Payroll"')))
    path = write(tmp_path, bad + good)
    report = run_pipeline(path, path.name)
    assert report["policy_count"] == 2
    broken = report["vdoms"]["bad"]
    assert "recommendations" not in broken
    assert "VDOM bad, FortiGate policy 151" in broken["errors"][0] and "Payroll" in broken["errors"][0]
    with app.test_client() as client:
        with path.open("rb") as upload:
            resp = client.post("/upload", data={"config_file": (upload, path.name)}, follow_redirects=True)
        assert resp.status_code == 200 and b"View domain" in resp.data
        assert b"Incomplete audit for VDOM bad" in client.get("/results?vdom=bad").data
        assert client.get("/export/rules?vdom=bad").status_code == 422
        assert client.get("/export/rules").status_code == 422
        assert client.get("/results?vdom=missing").status_code == 404
        assert set(client.get("/export/json").json["vdoms"]) == {"good", "bad"}
        assert client.get("/export/json?vdom=good").json["vdom"] == "good"
        rows = list(csv.DictReader(io.StringIO(client.get("/export/rules?vdom=good").get_data(as_text=True))))
        assert {row["VDOM"] for row in rows} == {"good"}
        assert rows[0]["Original_Policy_ID"] == "151"
        assert "UDP/53" in rows[0]["Service_Matches"] and "UDP/443" not in rows[0]["Service_Matches"]
        assert len(rows) == 1 and (rows[0]["Interface"], rows[0]["Action"]) == ("lan->vpn", "allow")


@pytest.mark.parametrize("ending,action,expected_count", [
    (policy(90, action="deny", services='"ALL"'), "ADD_DEFAULT_DENY", 3),
    (policy(90, action="deny", src="any", dst="any", services='"ALL"'), None, 2),
    (policy(90, action="deny", src="any", dst="any", services='"ALL"', extra="set logtraffic disable"),
     "ENABLE_DEFAULT_DENY_LOGGING", 2),
    (policy(90, action="deny", src="any", dst="any", services='"ALL"', extra='set schedule "weekdays"'),
     "ADD_DEFAULT_DENY", 3),
    (policy(90, action="deny", src="any", dst="any", services='"ALL"', extra="set status disable"),
     "ADD_DEFAULT_DENY", 3),
])
def test_final_deny_is_per_domain_and_repeatable(tmp_path, ending, action, expected_count):
    path = write(tmp_path, policies(policy(81), ending))
    result = recommend(fortigate.parse(path))
    proposed = result["proposed_rules"]
    assert len(proposed) == expected_count
    if "set status disable" in ending:
        assert proposed[1].policy_id == 90 and not proposed[1].enabled
        assert result["diff"][1]["rationale"] == "Retained disabled rule."
    assert [a["action_type"] for a in result["actions"] if "DEFAULT_DENY" in a["action_type"]] == ([action] if action else [])
    assert proposed[-1].interface == "any->any" and proposed[-1].log and proposed[-1].is_deny
    if action == "ENABLE_DEFAULT_DENY_LOGGING":
        assert result["diff"][-1]["change_type"] == "MODIFIED"
    repeated = recommend(proposed)
    assert not any("DEFAULT_DENY" in a["action_type"] for a in repeated["actions"])
    assert len(repeated["proposed_rules"]) == len(proposed)


def test_empty_and_populated_domains_keep_independent_defaults(tmp_path):
    path = write(tmp_path, domain("empty", policies()) + domain("active", policies(policy())))
    reports = run_pipeline(path, path.name)["vdoms"]
    for name, count in (("empty", 0), ("active", 1)):
        assert reports[name]["policy_count"] == count
        proposed = reports[name]["recommendations"]["proposed_rules"]
        assert len(proposed) == count + 1 and proposed[-1]["vdom"] == name
    with app.test_client() as client:
        with path.open("rb") as upload:
            resp = client.post("/upload", data={"config_file": (upload, path.name)}, follow_redirects=True)
        assert resp.request.path == "/results"
        assert b"Missing explicit final deny" not in resp.data
        assert b"Add default deny" in resp.data
        assert set(client.get("/export/json").json["vdoms_missing_final_deny"]) == {"empty", "active"}
        rows = list(csv.DictReader(io.StringIO(client.get("/export/rules").get_data(as_text=True))))
        assert [(r["VDOM"], r["Original_Position"]) for r in rows] == [("active", "1")]


def test_original_export_groups_by_status_and_keeps_policy_ids_local(tmp_path):
    shared = 'config global\nconfig system global\nset hostname "edge-fw"\nend\nend\n'
    decoy = 'config firewall address\nedit "app"\nset hostname "other"\nnext\nend\n'
    one = policies(policy(70, extra="set status disable"), policy(90), policy(11, action="deny"))
    two = policies(policy(11), policy(90, extra="set status disable"))
    path = write(tmp_path, shared + domain("first", decoy + one) + domain("second", two))
    with app.test_client() as client:
        with path.open("rb") as upload:
            resp = client.post("/upload", data={"config_file": (upload, path.name)}, follow_redirects=True)
        assert b"All VDOMs" in resp.data and b"Firewall hostname <strong>edge-fw" in resp.data
        assert b"Firewall hostname <strong>edge-fw" in client.get("/results?vdom=second").data
        rows = list(csv.DictReader(io.StringIO(client.get("/export/rules").get_data(as_text=True))))
        assert [(r["Status"], r["VDOM"], r["Original_Position"], r["Original_Policy_ID"]) for r in rows] == [
            ("Active", "first", "2", "90"), ("Active", "first", "3", "11"), ("Active", "second", "1", "11"),
            ("Disabled", "first", "1", "70"), ("Disabled", "second", "2", "90"),
        ]
        assert [r["Anomalies"] for r in rows] == [
            "Rule 90 shadows Rule 11", "Rule 11 is shadowed by Rule 90", "", "", "",
        ]


def test_redundant_rule_after_a_broad_deny_is_retained(tmp_path):
    catch_all = policy(90, action="deny", src="any", dst="any", services='"ALL"', extra="set logtraffic disable")
    narrower = policy(91, action="deny", services='"HTTPS"')
    path = write(tmp_path, policies(catch_all, narrower))
    result = recommend(fortigate.parse(path))
    original_deny, narrower_deny, final_deny = result["proposed_rules"]
    assert original_deny.policy_id == 90 and original_deny.log_mode == "disable"
    assert narrower_deny.policy_id == 91
    assert final_deny.policy_id is None and final_deny.log_mode == "all"
    assert [(a["action_type"], a["target_rule"]) for a in result["actions"]] == [
        ("REMOVE", 91), ("ADD_DEFAULT_DENY", None)]


def test_broad_allow_ahead_of_global_deny_remains_visible_for_review(tmp_path):
    allow = policy(20, src="any", dst="any", services='"ALL"')
    path = write(tmp_path, policies(allow))
    proposal = recommend(fortigate.parse(path))
    assert [r.action for r in proposal["proposed_rules"]] == ["allow", "deny"]
    assert any(a["action_type"] == "RESTRICT_ANY_ANY" and a["target_rule"] == 20 for a in proposal["actions"])
    second = recommend(proposal["proposed_rules"])
    assert [r.action for r in second["proposed_rules"]] == ["allow", "deny"]
    assert not any(a["action_type"] in ("REORDER", "ADD_DEFAULT_DENY") for a in second["actions"])
