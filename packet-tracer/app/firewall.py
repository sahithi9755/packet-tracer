from typing import Dict, List, Optional
from .routing import ip_to_int, parse_cidr


class FirewallRule:
    def __init__(self, rule_id: int, action: str, protocol: str,
                 source: str, dest_port_from: int, dest_port_to: int):
        self.id = rule_id
        self.action = action.lower()   # "allow" or "deny"
        self.protocol = protocol.upper()  # "TCP", "UDP", "ANY"
        self.source = source           # "ANY", "IP", or "CIDR"
        self.dest_port_from = dest_port_from
        self.dest_port_to = dest_port_to


class Firewall:
    def __init__(self, firewall_config: Dict):
        self.rules: List[FirewallRule] = []
        for r in firewall_config.get("rules", []):
            dp = r.get("destPort", {})
            self.rules.append(
                FirewallRule(
                    rule_id=r["id"],
                    action=r["action"],
                    protocol=r.get("protocol", "ANY"),
                    source=r.get("source", "ANY"),
                    dest_port_from=dp.get("from", 1),
                    dest_port_to=dp.get("to", 65535),
                )
            )

    def _ip_matches(self, pattern: str, ip: str) -> bool:
        if pattern == "ANY":
            return True

        if "/" in pattern:  # CIDR
            network_int, mask, _ = parse_cidr(pattern)
            ip_int = ip_to_int(ip)
            return (ip_int & mask) == (network_int & mask)

        # Single IP
        return pattern == ip

    def _protocol_matches(self, rule_proto: str, pkt_proto: str) -> bool:
        rule_proto = rule_proto.upper()
        pkt_proto = pkt_proto.upper()
        if rule_proto == "ANY":
            return True
        return rule_proto == pkt_proto

    def _port_matches(self, rule_from: int, rule_to: int, pkt_port: int) -> bool:
        return rule_from <= pkt_port <= rule_to

    def apply(self, source_ip: str, protocol: str, dest_port: int, trace_list: List[Dict]) -> str:
        for rule in self.rules:
            if (self._protocol_matches(rule.protocol, protocol) and
                    self._ip_matches(rule.source, source_ip) and
                    self._port_matches(rule.dest_port_from, rule.dest_port_to, dest_port)):

                if rule.action == "deny":
                    trace_list.append({
                        "location": "Firewall",
                        "action": f"Packet blocked by rule #{rule.id}"
                    })
                    return "blocked"
                else:
                    trace_list.append({
                        "location": "Firewall",
                        "action": f"Packet allowed by rule #{rule.id}"
                    })
                    return "allowed"

        # Default allow if no rule matched
        trace_list.append({
            "location": "Firewall",
            "action": "No matching rule - default allow"
        })
        return "allowed"
