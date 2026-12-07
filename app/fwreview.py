"""Firewall rule review for CIP-003 Attachment 1, Section 3.1 (and the 6.x detection controls on vendor paths).

Reads a FortiGate configuration backup ("config firewall policy" blocks), a Palo Alto PAN-OS / Panorama XML
configuration (security rulebase) or a Cisco ASA / Firepower Threat Defense running config (access-list ACEs), and flags permit rules an auditor would question: any-to-any, any source or
destination, any service or application, no stated reason, logging off, and vendor VPN rules without threat
inspection or always on. Read-only: configs are parsed as data and never executed. Other brands can be added as
parsers that return the same Rule list.
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

VPN_HINTS = ("ssl.root", "ssl.", "vpn", "ipsec", "dialup", "vendor", "remote", "globalprotect", "gp-", "anyconnect")


@dataclass
class Rule:
    id: str
    attrs: dict[str, list[str]] = field(default_factory=dict)

    def get(self, k: str) -> list[str]:
        return self.attrs.get(k, [])

    def one(self, k: str, default: str = "") -> str:
        v = self.get(k)
        return v[0] if v else default

    @property
    def label(self) -> str:
        name = self.one("name")
        if name and name == self.id:
            return f"Rule '{name}'"
        return f"Policy {self.id}" + (f" ({name})" if name else "")


@dataclass
class Issue:
    severity: str  # high | medium | low
    rule: str
    code: str  # requirement it bears on
    text: str


def parse_fortigate_policies(text: str) -> list[Rule]:
    rules, in_block, cur, depth = [], False, None, 0
    for raw in text.splitlines():
        line = raw.strip()
        if not in_block:
            if line == "config firewall policy":
                in_block, depth = True, 0
            continue
        if line.startswith("config "):
            depth += 1
            continue
        if line == "end":
            if depth:
                depth -= 1
                continue
            in_block = False
            continue
        if depth:
            continue
        if line.startswith("edit "):
            cur = Rule(id=line[5:].strip().strip('"'))
        elif line == "next" and cur is not None:
            rules.append(cur)
            cur = None
        elif line.startswith("set ") and cur is not None:
            try:
                parts = shlex.split(line[4:])
            except ValueError:
                parts = line[4:].split()
            if parts:
                cur.attrs[parts[0]] = parts[1:]
    return rules


def _any(values: list[str]) -> bool:
    return any(v.lower() in ("all", "any", "all_icmp") for v in values) or not values


def review(rules: list[Rule]) -> list[Issue]:
    issues: list[Issue] = []
    for r in rules:
        if r.one("status") == "disable" or r.one("action", "deny") != "accept":
            continue
        src_any, dst_any = _any(r.get("srcaddr")), _any(r.get("dstaddr"))
        svc_any = any(v.upper() == "ALL" for v in r.get("service")) or not r.get("service")
        if r.get("application") and _any(r.get("application")) and not svc_any:
            issues.append(Issue("medium", r.label, "CIP-003 Att1 S3.1",
                                "Allows any application. Name the applications the business need requires."))
        vendor = any(h in i.lower() for i in r.get("srcintf") for h in VPN_HINTS) or \
            any(h in (r.one("name") + " " + " ".join(r.get("groups") + r.get("users"))).lower() for h in ("vendor",))
        if vendor and src_any and not dst_any and (r.get("groups") or r.get("users")):
            src_any = False  # VPN rules are scoped by user group, not source address
        if src_any and dst_any:
            issues.append(Issue("high", r.label, "CIP-003 Att1 S3.1",
                                "Allows any source to any destination. Section 3.1 expects only necessary access."))
        elif src_any or dst_any:
            issues.append(Issue("medium", r.label, "CIP-003 Att1 S3.1",
                                f"Allows {'any source' if src_any else 'any destination'}. Narrow it to the hosts "
                                f"that need it, or record why it must stay open."))
        if svc_any:
            issues.append(Issue("medium", r.label, "CIP-003 Att1 S3.1",
                                "Allows all services. List the protocols and ports the business need requires."))
        if not (r.one("comments") or r.one("name")):
            issues.append(Issue("low", r.label, "CIP-003 Att1 S3.1",
                                "No name or comment. Auditors look for the reason each permitted rule exists."))
        if r.one("logtraffic") == "disable":
            issues.append(Issue("low", r.label, "CIP-003 Att1 S6.1" if vendor else "CIP-003 Att1 S3.1",
                                "Traffic logging is off, so sessions through this rule leave no record."))
        if vendor:
            if not (r.get("ips-sensor") or r.get("av-profile") or r.one("utm-status") == "enable"):
                issues.append(Issue("medium", r.label, "CIP-003 Att1 S6.3",
                                    "Vendor remote access rule without IPS or antivirus inspection. That's the usual "
                                    "way to detect malicious communications on the vendor path."))
            if r.one("schedule", "always") == "always":
                issues.append(Issue("low", r.label, "CIP-003 Att1 S6.2",
                                    "Vendor rule is always on. A schedule, or disabling it between approved "
                                    "windows, makes 6.2 easy to show."))
    return issues


def summarize(rules: list[Rule], issues: list[Issue]) -> dict:
    accept = [r for r in rules if r.one("action", "deny") == "accept" and r.one("status") != "disable"]
    return {"rules": len(rules), "accept": len(accept),
            "high": sum(i.severity == "high" for i in issues), "medium": sum(i.severity == "medium" for i in issues),
            "low": sum(i.severity == "low" for i in issues)}


def parse_panos_rules(text: str) -> list[Rule]:
    """Security rules from a PAN-OS running-config or Panorama export (rulebase, pre- and post-rulebase)."""
    import xml.etree.ElementTree as ET
    if "<!ENTITY" in text or "<!DOCTYPE" in text:
        raise ValueError("Config contains a DTD; refusing to parse it.")
    root = ET.fromstring(text)

    def members(entry, tag):
        node = entry.find(tag)
        return [m.text.strip() for m in node.findall("member") if m.text] if node is not None else []

    rules = []
    for base in ("rulebase", "pre-rulebase", "post-rulebase"):
        for entry in root.iter():
            if entry.tag != base:
                continue
            for r in entry.findall("./security/rules/entry"):
                services = members(r, "service")
                apps = members(r, "application")
                attrs = {
                    "name": [r.get("name", "")],
                    "srcintf": members(r, "from"), "dstintf": members(r, "to"),
                    "srcaddr": members(r, "source"), "dstaddr": members(r, "destination"),
                    "users": [u for u in members(r, "source-user") if u.lower() != "any"],
                    "application": apps,
                    "service": ["ALL"] if (not services or services == ["any"]) and (not apps or "any" in apps)
                    else services,
                    "action": ["accept" if (r.findtext("action") or "") == "allow" else "deny"],
                    "comments": [r.findtext("description") or ""],
                    "schedule": [r.findtext("schedule") or "always"],
                }
                if (r.findtext("disabled") or "no") == "yes":
                    attrs["status"] = ["disable"]
                if (r.findtext("log-end") or "yes") == "no":
                    attrs["logtraffic"] = ["disable"]
                if r.find("profile-setting") is not None:
                    attrs["utm-status"] = ["enable"]
                rules.append(Rule(id=r.get("name", "?"), attrs={k: v for k, v in attrs.items() if v != [""]}))
    return rules


def looks_like_panos(text: str) -> bool:
    head = text[:5000]
    return "<config" in head and ("rulebase" in text and "<security>" in text)


def parse_any(text: str) -> tuple[str, list[Rule]]:
    if looks_like_fortigate(text):
        return "FortiGate", parse_fortigate_policies(text)
    if looks_like_panos(text):
        return "PAN-OS", parse_panos_rules(text)
    if looks_like_asa(text):
        return ("Cisco FTD" if ("NGFW Version" in text or "CSM_FW_ACL_" in text) else "Cisco ASA"), \
            parse_asa_rules(text)
    raise ValueError("That doesn't look like a FortiGate backup, a PAN-OS XML configuration or a Cisco ASA / FTD "
                     "running config.")


def looks_like_fortigate(text: str) -> bool:
    return bool(re.search(r"^\s*config firewall policy\s*$", text, re.M))


# --- Cisco ASA / Firepower Threat Defense ----------------------------------------------------------------------

_ASA_PROTO_ALL = {"ip"}


def looks_like_asa(text: str) -> bool:
    return bool(re.search(r"^access-list \S+ (extended|advanced) (permit|deny|trust) ", text, re.M)) and \
        bool(re.search(r"^(ASA Version|: Saved|access-group |hostname |NGFW Version)", text, re.M))


def _asa_addr(tok: list[str], i: int) -> tuple[list[str], int]:
    """One address spec starting at tok[i]: any / any4 / any6 / host X / object N / object-group N /
    interface N / X MASK. Returns (values, next index)."""
    t = tok[i] if i < len(tok) else ""
    if t in ("any", "any4", "any6"):
        return ["any"], i + 1
    if t in ("host", "object", "object-group", "interface", "object-group-user", "user", "user-group",
             "security-group", "object-group-security"):
        return [f"{t} {tok[i + 1]}" if t != "host" else tok[i + 1]], i + 2
    if re.match(r"^[\d.:a-fA-F/]+$", t) and i + 1 < len(tok) and re.match(r"^[\d.]+$", tok[i + 1]):
        return [f"{t} {tok[i + 1]}"], i + 2
    return [t], i + 1


def _asa_port(tok: list[str], i: int) -> tuple[list[str], int]:
    t = tok[i] if i < len(tok) else ""
    if t in ("eq", "lt", "gt", "neq"):
        return [f"{t} {tok[i + 1]}"], i + 2
    if t == "range":
        return [f"range {tok[i + 1]}-{tok[i + 2]}"], i + 3
    if t == "object-group" and i + 1 < len(tok) and _asa_port_group(tok[i + 1]):
        return [f"object-group {tok[i + 1]}"], i + 2
    return [], i


_PORT_GROUPS: set[str] = set()


def _asa_port_group(name: str) -> bool:
    return name in _PORT_GROUPS


def parse_asa_rules(text: str) -> list[Rule]:
    """Permit/deny ACEs from an ASA `show running-config` or an FTD running config (FMC-generated
    `advanced` ACEs). Interfaces come from `access-group` bindings; ACLs used as AnyConnect `vpn-filter`s are
    treated as vendor/VPN paths."""
    lines = text.splitlines()
    _PORT_GROUPS.clear()
    for ln in lines:
        m = re.match(r"^object-group service (\S+)(?:\s+(tcp|udp|tcp-udp))?\s*$", ln)
        if m and m.group(2):  # protocol-specific port groups are used in the port position
            _PORT_GROUPS.add(m.group(1))
    bound: dict[str, list[str]] = {}
    for ln in lines:
        m = re.match(r"^access-group (\S+) (in|out) interface (\S+)", ln)
        if m:
            bound.setdefault(m.group(1), []).append(m.group(3))
        m = re.match(r"^access-group (\S+) global", ln)
        if m:
            bound.setdefault(m.group(1), []).append("any")
    # group-policy X attributes / vpn-filter value ACL: the ACL is scoped to the users of that group policy.
    vpn_filters: dict[str, list[str]] = {}
    policy = None
    for ln in lines:
        m = re.match(r"^group-policy (\S+) attributes", ln)
        if m:
            policy = m.group(1)
            continue
        if ln and not ln.startswith(" "):
            policy = None
        m = re.match(r"^\s+vpn-filter value (\S+)", ln)
        if m:
            vpn_filters.setdefault(m.group(1), []).append(policy or "group-policy")
    inspected = bool(re.search(r"^\s*(sfr fail-(open|close)|ips (inline|promiscuous))", text, re.M)) or \
        "NGFW Version" in text or "CSM_FW_ACL_" in text
    rules: list[Rule] = []
    remarks: dict[str, list[str]] = {}
    counters: dict[str, int] = {}
    for ln in lines:
        m = re.match(r"^access-list (\S+) remark (.*)$", ln)
        if m:
            remarks.setdefault(m.group(1), []).append(m.group(2).strip())
            continue
        m = re.match(r"^access-list (\S+) (extended|advanced) (permit|deny|trust) (.*)$", ln)
        if not m:
            continue
        acl, action, rest = m.group(1), m.group(3), m.group(4)
        tok = rest.split()
        counters[acl] = counters.get(acl, 0) + 1
        attrs: dict[str, list[str]] = {}
        rule_id = None
        if "rule-id" in tok:
            k = tok.index("rule-id")
            rule_id = tok[k + 1] if k + 1 < len(tok) else None
            tok = tok[:k] + tok[k + 2:]
        # protocol: name, number, or object/object-group service
        if tok and tok[0] in ("object", "object-group"):
            proto, i = [f"{tok[0]} {tok[1]}"], 2
        else:
            proto, i = [tok[0] if tok else "ip"], 1
        srcintf = dstintf = None
        if i < len(tok) and tok[i] == "ifc":
            srcintf, i = tok[i + 1], i + 2
        src, i = _asa_addr(tok, i)
        _sp, i = _asa_port(tok, i)
        if i < len(tok) and tok[i] == "ifc":
            dstintf, i = tok[i + 1], i + 2
        dst, i = _asa_addr(tok, i)
        dport, i = _asa_port(tok, i)
        tail = tok[i:]
        if proto[0] in _ASA_PROTO_ALL | {"tcp", "udp", "tcp-udp"} and not dport:
            service = ["ALL"]  # every port of the protocol
        else:
            service = [p for p in [proto[0] if proto[0] not in _ASA_PROTO_ALL else ""] + dport if p] or ["ALL"]
        name = ""
        notes = remarks.pop(acl, [])
        for r_ in notes:
            n = re.match(r"rule-id \d+: L7 RULE: (.+)$", r_)
            if n:
                name = n.group(1).strip()
        comments = [r_ for r_ in notes if not re.match(r"rule-id \d+: (ACCESS POLICY|L7 RULE|L4 RULE)", r_)]
        intfs = [srcintf] if srcintf else bound.get(acl, [])
        if acl in vpn_filters:
            intfs = intfs + ["vpn-filter"]
            attrs["groups"] = vpn_filters[acl]
        attrs.update({
            "name": [name] if name else [],
            "srcintf": intfs,
            "dstintf": [dstintf] if dstintf else [],
            "srcaddr": src, "dstaddr": dst, "service": service,
            "action": ["accept" if action in ("permit", "trust") else "deny"],
            "comments": [" ".join(comments)] if comments else [],
        })
        if "inactive" in tail:
            attrs["status"] = ["disable"]
        if "log" in tail and tail[tail.index("log") + 1:tail.index("log") + 2] == ["disable"]:
            attrs["logtraffic"] = ["disable"]
        if "event-log" in tail and tail[tail.index("event-log") + 1:tail.index("event-log") + 2] == ["none"]:
            attrs["logtraffic"] = ["disable"]
        if "time-range" in tail:
            attrs["schedule"] = [tail[tail.index("time-range") + 1]]
        if inspected and action == "permit":
            attrs["utm-status"] = ["enable"]
        rid = f"{acl} #{counters[acl]}" + (f" (rule-id {rule_id})" if rule_id else "")
        rules.append(Rule(id=rid, attrs={k: v for k, v in attrs.items() if v}))
    return rules
