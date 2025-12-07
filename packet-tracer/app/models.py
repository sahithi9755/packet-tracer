from pydantic import BaseModel
from typing import Optional, List


class PacketInput(BaseModel):
    sourceIp: str
    destinationHostname: Optional[str] = None
    destinationIp: Optional[str] = None
    destinationPort: int
    protocol: str  # "TCP" or "UDP"
    ttl: int       # initial TTL


class TraceStep(BaseModel):
    location: str
    action: str


class TraceResponse(BaseModel):
    trace: List[TraceStep]
