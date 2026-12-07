"""Cisco ASA and Firepower Threat Defense parsing for the Section 3.1 firewall review."""
from pathlib import Path

import pytest

from app.fwreview import looks_like_asa, parse_any, review, summarize

ASA = (Path(__file__).resolve().parent.parent / "samples" / "cisco_asa_running_config.txt").read_text()

FTD = """NGFW Version 7.4.1
!
hostname west-sub-ftd
access-group CSM_FW_ACL_ global
access-list CSM_FW_ACL_ remark rule-id 268434432: ACCESS POLICY: West Sub Policy - Mandatory
access-list CSM_FW_ACL_ remark rule-id 268435460: L7 RULE: SCADA to RTU DNP3
access-list CSM_FW_ACL_ advanced permit tcp ifc outside host 10.20.0.10 ifc inside host 10.50.1.20 eq 20000 rule-id 268435460 event-log flow-end
access-list CSM_FW_ACL_ remark rule-id 268435461: L7 RULE: temp-allow
access-list CSM_FW_ACL_ advanced permit ip ifc outside any ifc inside any rule-id 268435461 event-log none
access-list CSM_FW_ACL_ remark rule-id 268434433: L4 RULE: DEFAULT ACTION RULE
access-list CSM_FW_ACL_ advanced deny ip any any rule-id 268434433 event-log flow-start
"""


def by_rule(issues):
    out = {}
    for i in issues:
        out.setdefault(i.rule, []).append(i)
    return out


def test_asa_detected_and_parsed():
    brand, rules = parse_any(ASA)
    assert brand == "Cisco ASA" and looks_like_asa(ASA)
    assert [r.id for r in rules][:2] == ["outside_in #1", "outside_in #2"]
    first = rules[0]
    assert first.get("srcintf") == ["outside"] and first.one("comments").startswith("SCADA master")
    assert rules[3].one("status") == "disable"          # inactive ACE
    assert rules[4].one("action") == "deny"


def test_asa_review_findings():
    _b, rules = parse_any(ASA)
    issues = review(rules)
    found = by_rule(issues)
    assert "Policy outside_in #1" not in found          # documented, scoped DNP3 rule is clean
    assert [i.severity for i in found["Policy outside_in #2"]].count("high") == 1   # permit ip any any
    assert any("logging is off" in i.text for i in found["Policy outside_in #3"])
    assert "Policy outside_in #4" not in found          # inactive
    relay = found["Policy VENDOR_RELAY #1"]
    assert not any("any source" in i.text for i in relay)       # vpn-filter scoped by group policy
    assert not any(i.code == "CIP-003 Att1 S6.2" for i in relay)  # time-range bounds it
    oem = {i.code for i in found["Policy VENDOR_OEM #1"]}
    assert {"CIP-003 Att1 S6.2", "CIP-003 Att1 S6.3"} <= oem
    assert summarize(rules, issues)["high"] == 1


def test_ftd_running_config():
    brand, rules = parse_any(FTD)
    assert brand == "Cisco FTD"
    names = [r.one("name") for r in rules]
    assert names[:2] == ["SCADA to RTU DNP3", "temp-allow"]
    assert rules[0].get("srcintf") == ["outside"] and rules[0].get("dstintf") == ["inside"]
    found = by_rule(review(rules))
    assert not any(k.startswith("Policy CSM_FW_ACL_ #1") for k in found)
    temp = next(v for k, v in found.items() if "#2" in k)
    assert any(i.severity == "high" for i in temp) and any("logging is off" in i.text for i in temp)


def test_unknown_format_still_rejected():
    with pytest.raises(ValueError):
        parse_any("hostname router\ninterface Gi0/0\n")
