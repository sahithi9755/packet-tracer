from fastapi import FastAPI
from typing import List

from .models import PacketInput, TraceStep, TraceResponse
from .config_loader import load_dns_config, load_routes_config, load_firewall_config
from .dns_resolver import DNSResolver
from .routing import RoutingEngine
from .firewall import Firewall


app = FastAPI()

dns_resolver: DNSResolver = None
routing_engine: RoutingEngine = None
firewall: Firewall = None


@app.on_event("startup")
async def startup_event():
    global dns_resolver, routing_engine, firewall

    dns_config = load_dns_config()
    routes_config = load_routes_config()
    firewall_config = load_firewall_config()

    dns_resolver = DNSResolver(dns_config)
    routing_engine = RoutingEngine(routes_config)
    firewall = Firewall(firewall_config)


@app.post("/trace", response_model=TraceResponse)
async def trace_packet(packet_input: PacketInput):
    trace: List[TraceStep] = []

    # 1. Determine destination IP (DNS if needed)
    dest_ip = packet_input.destinationIp
    if dest_ip is None and packet_input.destinationHostname:
        try:
            resolved_ip = dns_resolver.resolve(packet_input.destinationHostname)
            dest_ip = resolved_ip
            trace.append(TraceStep(
                location="DNS Resolver",
                action=f"Resolved {packet_input.destinationHostname} to {resolved_ip}"
            ))
        except LookupError:
            trace.append(TraceStep(
                location="DNS Resolver",
                action=f"NXDOMAIN: {packet_input.destinationHostname} not found"
            ))
            return TraceResponse(trace=trace)
        except ValueError as e:
            trace.append(TraceStep(
                location="DNS Resolver",
                action=str(e)
            ))
            return TraceResponse(trace=trace)

    if dest_ip is None:
        trace.append(TraceStep(
            location="Input Validation",
            action="No destinationIp or destinationHostname provided"
        ))
        return TraceResponse(trace=trace)

    # Copy mutable packet state
    current_ttl = packet_input.ttl
    source_ip = packet_input.sourceIp
    protocol = packet_input.protocol
    dest_port = packet_input.destinationPort

    # 2. Simulate routing + firewall
    while True:
        if current_ttl <= 0:
            trace.append(TraceStep(
                location="Router",
                action="Time to Live (TTL) exceeded"
            ))
            break

        route = routing_engine.find_best_route(dest_ip)
        if route is None:
            trace.append(TraceStep(
                location="Router",
                action=f"No route to host for {dest_ip}"
            ))
            break

        # Decrement TTL
        current_ttl -= 1

        # If route is DIRECT, we reached destination network
        if route.next_hop is None or route.next_hop == "DIRECT":
            trace.append(TraceStep(
                location=route.name,
                action=f"Reached destination network {route.cidr} via {route.interface} "
                       f"(TTL now {current_ttl})"
            ))

            # Apply firewall now
            fw_result = firewall.apply(source_ip, protocol, dest_port, trace_list=[])
            # firewall.apply added dicts, convert them to TraceStep
            # but we passed trace_list=[], so we actually need to change that design:
            # Instead, pass a normal python list, then extend as TraceStep objects.

            # --- FIX: call firewall with a simple list and then append ---
            fw_log: List[dict] = []
            fw_result = firewall.apply(source_ip, protocol, dest_port, fw_log)
            for step in fw_log:
                trace.append(TraceStep(location=step["location"], action=step["action"]))

            if fw_result == "blocked":
                # Simulation ends here
                break
            else:
                # Delivered to destination host
                trace.append(TraceStep(
                    location="Destination Host",
                    action="Packet delivered successfully"
                ))
                break
        else:
            # Forward to next hop and continue loop
            trace.append(TraceStep(
                location=route.name,
                action=f"Forwarded to next hop {route.next_hop} via {route.interface} "
                       f"(TTL now {current_ttl})"
            ))
            # For a more advanced simulation, you could change source_ip to route.next_hop,
            # but for now we just simulate hops logically and rely on TTL to limit.
            continue

    return TraceResponse(trace=trace)
