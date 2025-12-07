import json
from pathlib import Path
from typing import Any, Dict


BASE_DIR = Path(__file__).resolve().parent.parent  # root folder (packet-tracer)


def load_json_config(relative_path: str) -> Dict[str, Any]:
    config_path = BASE_DIR / relative_path
    with config_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def load_dns_config() -> Dict[str, Any]:
    return load_json_config("configs/dns.json")


def load_routes_config() -> Dict[str, Any]:
    return load_json_config("configs/routes.json")


def load_firewall_config() -> Dict[str, Any]:
    return load_json_config("configs/firewall.json")
