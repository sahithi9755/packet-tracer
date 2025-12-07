from typing import List, Dict, Optional


def ip_to_int(ip_str: str) -> int:
    parts = ip_str.split(".")
    return (int(parts[0]) << 24) + (int(parts[1]) << 16) + (int(parts[2]) << 8) + int(parts[3])


def parse_cidr(cidr: str):
    """
    Returns (network_int, mask, prefix_len)
    """
    network_str, prefix_len_str = cidr.split("/")
    prefix_len = int(prefix_len_str)
    network_int = ip_to_int(network_str)
    mask = ((1 << 32) - 1) << (32 - prefix_len) & 0xFFFFFFFF
    return network_int, mask, prefix_len


class Route:
    def __init__(self, name: str, cidr: str, next_hop: Optional[str], interface: str):
        self.name = name
        self.cidr = cidr
        self.next_hop = next_hop  # None or "DIRECT"
        self.interface = interface


class RoutingEngine:
    def __init__(self, routes_config: Dict):
        self.routes: List[Route] = []
        for r in routes_config.get("routes", []):
            self.routes.append(
                Route(
                    name=r.get("name", "Router"),
                    cidr=r["cidr"],
                    next_hop=r.get("nextHop"),
                    interface=r["interface"],
                )
            )

    def find_best_route(self, dest_ip: str) -> Optional[Route]:
        dest_int = ip_to_int(dest_ip)
        best_route = None
        best_prefix = -1

        for route in self.routes:
            network_int, mask, prefix_len = parse_cidr(route.cidr)
            if (dest_int & mask) == (network_int & mask):
                if prefix_len > best_prefix:
                    best_prefix = prefix_len
                    best_route = route

        return best_route
