"""
IP threat intel MCP server.

Exposes 3 tools that look up an IP address on AbuseIPDB, GreyNoise and
AlienVault OTX, plus parse_log to read an sshd auth log.
API keys are read from environment variables:
    ABUSEIPDB_API_KEY, GREYNOISE_API_KEY, OTX_API_KEY

Run with:  uv run ip_intel_server.py   (talks MCP over stdio)
"""

import ipaddress
import os

import requests
from mcp.server.mcpserver import MCPServer  # mcp 2.x name for FastMCP (same API)

from log_parser import parse_auth_log

mcp = MCPServer("ip-intel")

TIMEOUT = 10  # seconds to wait for each API
OTX_TIMEOUT = 30  # OTX can take 10+ seconds for IPs with lots of pulses


def check_ip(ip: str) -> str | None:
    """Return an error message if ip isn't a valid IP address, else None."""
    try:
        ipaddress.ip_address(ip)
        return None
    except ValueError:
        return f"'{ip}' is not a valid IP address"


@mcp.tool()
def check_abuseipdb(ip: str) -> dict:
    """Look up an IP on AbuseIPDB and return its abuse score and report info."""
    bad_ip = check_ip(ip)
    if bad_ip:
        return {"error": bad_ip}

    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        return {"error": "ABUSEIPDB_API_KEY is not set"}

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()["data"]
    except Exception as e:
        return {"error": f"AbuseIPDB request failed: {e}"}

    # only keep the fields that are actually useful
    return {
        "ip": data.get("ipAddress"),
        "abuse_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "distinct_reporters": data.get("numDistinctUsers"),
        "last_reported": data.get("lastReportedAt"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "usage_type": data.get("usageType"),
        "is_tor": data.get("isTor"),
    }


@mcp.tool()
def check_greynoise(ip: str) -> dict:
    """Look up an IP on GreyNoise (community API) to see if it's internet noise."""
    bad_ip = check_ip(ip)
    if bad_ip:
        return {"error": bad_ip}

    key = os.environ.get("GREYNOISE_API_KEY")
    if not key:
        return {"error": "GREYNOISE_API_KEY is not set"}

    try:
        resp = requests.get(
            f"https://api.greynoise.io/v3/community/{ip}",
            headers={"key": key, "Accept": "application/json"},
            timeout=TIMEOUT,
        )
        # GreyNoise returns 404 when it has never seen the IP, that's not an error
        if resp.status_code == 404:
            return {"ip": ip, "seen": False, "message": resp.json().get("message")}
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        return {"error": f"GreyNoise request failed: {e}"}

    return {
        "ip": data.get("ip"),
        "seen": True,
        "noise": data.get("noise"),  # seen scanning the internet
        "riot": data.get("riot"),  # known benign service (google, cloudflare, etc)
        "classification": data.get("classification"),
        "name": data.get("name"),
        "last_seen": data.get("last_seen"),
        "link": data.get("link"),
    }


@mcp.tool()
def check_otx(ip: str) -> dict:
    """Look up an IP on AlienVault OTX and return reputation and pulse info."""
    bad_ip = check_ip(ip)
    if bad_ip:
        return {"error": bad_ip}

    key = os.environ.get("OTX_API_KEY")
    if not key:
        return {"error": "OTX_API_KEY is not set"}

    # OTX uses a different path for IPv4 and IPv6
    section = "IPv6" if ipaddress.ip_address(ip).version == 6 else "IPv4"

    try:
        resp = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/{section}/{ip}/general",
            headers={"X-OTX-API-KEY": key},
            timeout=OTX_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        return {"error": f"OTX request failed: {e}"}

    pulse_info = data.get("pulse_info", {})
    pulses = pulse_info.get("pulses", [])

    return {
        "ip": data.get("indicator"),
        "reputation": data.get("reputation"),
        "country": data.get("country_name"),
        "asn": data.get("asn"),
        "pulse_count": pulse_info.get("count", 0),
        # just the names of the first few pulses so the output stays short
        "pulse_names": [p.get("name") for p in pulses[:5]],
    }


@mcp.tool()
def parse_log(path: str) -> dict:
    """
    Parse an sshd auth log and return each IP with its failed login count
    and the usernames it tried, e.g.
    {"1.2.3.4": {"failed_attempts": 3, "usernames": ["admin", "root"]}}
    """
    try:
        return parse_auth_log(path)
    except Exception as e:
        return {"error": f"could not read log '{path}': {e}"}


if __name__ == "__main__":
    mcp.run(transport="stdio")
