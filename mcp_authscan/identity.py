"""How mcp-authscan identifies itself on the wire: one User-Agent, one clientInfo.

Every request a scan sends carries USER_AGENT, and every MCP initialize carries
CLIENT_INFO, both naming the installed package version. Before this module the
scanner sent its internal probe-module constant (2.0.0) as the User-Agent version, clientInfo
versions "2.0.0", "1", "1.0", "eqe-1" or an assurance version, and some probes
sent no User-Agent at all (Python-urllib). tests/test_wire_identity.py captures a
full scan and holds every request to this.
"""
from mcp_authscan import __version__

USER_AGENT = "mcp-authscan/" + __version__


def client_info():
    return {"name": "mcp-authscan", "version": __version__}
