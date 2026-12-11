"""MCP tools: a bad project or advisory id reaches the agent as a readable message, and the
wrapper keeps each tool's parameters in its schema. Runs in a child process because importing
the MCP server opens the store for the life of the process."""
import subprocess
import sys

CHILD = r'''
import asyncio
from mcp.server.mcpserver.exceptions import ToolError
from vexgraph import mcp_server as m

def err(fn, *a):
    try:
        fn(*a)
    except ToolError as e:
        return str(e)
    return "no error"

print(err(m.project_vulns, "nope"))
print(err(m.vuln_paths, "owasp-nodegoat", "GHSA-none"))
print(err(m.simulate_upgrade, "owasp-nodegoat", "qs", "banana"))
tools = {t.name: t for t in asyncio.run(m.mcp.list_tools())}
print(len(tools), sorted(tools["vuln_paths"].input_schema["required"]))
m.db.close()
'''


def test_bad_ids_give_readable_errors_and_schemas_survive():
    out = subprocess.run([sys.executable, "-c", CHILD], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    lines = out.stdout.strip().splitlines()
    assert "no project 'nope'" in lines[0]
    assert "no advisory 'GHSA-none'" in lines[1]
    assert "not a valid npm version" in lines[2]
    assert lines[3] == "17 ['project', 'vuln_id']"
