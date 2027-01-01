"""Typed, allowlisted Nmap wrapper for the isolated lab.

agent.py uses this from the command line, and mcp_server.py exposes it over MCP.
Both go through the same checks.
"""
import ipaddress
import os
import re
import subprocess

from pydantic import BaseModel, Field, field_validator

# Set LAB_SUBNET to match your Proxmox lab network.
ALLOWED_SUBNET = ipaddress.IPv4Network(os.environ.get("LAB_SUBNET", "192.168.50.0/24"))
if not ALLOWED_SUBNET.is_private or ALLOWED_SUBNET.prefixlen < 24:
    raise ValueError("LAB_SUBNET must be a private range of /24 or smaller.")

# "vuln" is left out because that category contains intrusive and crash-prone
# scripts. Plain "safe" is left out because it also runs broadcast scripts and
# scripts that contact third parties, which would leave the lab subnet.
ALLOWED_SCRIPTS = {
    "default and safe",
    "http-title",
    "smb-os-discovery",
    "smb2-security-mode",
}
MAX_PORTS = 1024
MAX_OUTPUT = 8000


class NmapScanRequest(BaseModel):
    target_ip: str = Field(description="IPv4 host address inside the lab subnet")
    ports: str = Field(default="22,80,135,139,443,445,3389")
    nse_script: str = Field(default="default and safe")

    @field_validator("target_ip")
    @classmethod
    def validate_ip_in_lab(cls, v: str) -> str:
        ip = ipaddress.IPv4Address(v)
        if ip not in ALLOWED_SUBNET:
            raise ValueError(f"Blocked: {v} is outside the authorized lab subnet.")
        if ip in (ALLOWED_SUBNET.network_address, ALLOWED_SUBNET.broadcast_address):
            raise ValueError(f"Blocked: {v} is not a single host address.")
        return str(ip)

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, v: str) -> str:
        total = 0
        for part in v.split(","):
            match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", part)
            if not match:
                raise ValueError(f"Blocked: '{part}' is not a port or port range.")
            low = int(match[1])
            high = int(match[2] or low)
            if not 1 <= low <= high <= 65535:
                raise ValueError(f"Blocked: '{part}' is not a valid port range.")
            total += high - low + 1
        if total > MAX_PORTS:
            raise ValueError(f"Blocked: {total} ports requested, limit is {MAX_PORTS}.")
        return v

    @field_validator("nse_script")
    @classmethod
    def validate_script(cls, v: str) -> str:
        if v not in ALLOWED_SCRIPTS:
            raise ValueError(f"Blocked: NSE script '{v}' is not in the allowlist.")
        return v


def build_command(request: NmapScanRequest) -> list[str]:
    return [
        "nmap", "-sV", "-Pn", "-T4",
        "--script", request.nse_script,
        "-p", request.ports,
        request.target_ip,
    ]


def run_nmap(request: NmapScanRequest) -> str:
    """Run one scoped service scan. Raises RuntimeError if it does not finish,
    so that an error message is never triaged as if it were scan output."""
    try:
        result = subprocess.run(
            build_command(request),  # argument list, so no shell is involved
            stdin=subprocess.DEVNULL,  # keep nmap away from the MCP server's input
            capture_output=True, text=True, timeout=180,
        )
    except FileNotFoundError:
        raise RuntimeError("nmap is not installed or not on PATH.") from None
    except subprocess.TimeoutExpired:
        raise RuntimeError("Scan stopped after 180 seconds.") from None
    if result.returncode != 0:
        raise RuntimeError(f"nmap failed: {result.stderr.strip()}")
    if len(result.stdout) > MAX_OUTPUT:
        return result.stdout[:MAX_OUTPUT] + "\n[output truncated]"
    return result.stdout
