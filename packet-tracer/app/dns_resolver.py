from typing import List, Dict, Set


class DnsRecord:
    def __init__(self, record_type: str, name: str, ip: str = None, alias: str = None):
        self.type = record_type  # "A" or "CNAME"
        self.name = name
        self.ip = ip
        self.alias = alias


class DNSResolver:
    def __init__(self, dns_config: Dict):
        self.records: List[DnsRecord] = []
        for rec in dns_config.get("records", []):
            r_type = rec.get("type")
            name = rec.get("name")
            if r_type == "A":
                self.records.append(DnsRecord("A", name, ip=rec.get("ip")))
            elif r_type == "CNAME":
                self.records.append(DnsRecord("CNAME", name, alias=rec.get("alias")))

    def resolve(self, hostname: str) -> str:
        visited: Set[str] = set()
        current = hostname

        while True:
            if current in visited:
                raise ValueError(f"CNAME loop detected for {hostname}")
            visited.add(current)

            # Try A record
            for r in self.records:
                if r.type == "A" and r.name == current:
                    return r.ip

            # Try CNAME
            for r in self.records:
                if r.type == "CNAME" and r.name == current:
                    current = r.alias
                    break
            else:
                # No A or CNAME found
                raise LookupError(f"NXDOMAIN for {hostname}")
