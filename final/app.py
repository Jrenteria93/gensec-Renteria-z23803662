"""
SSH triage agent.

Uses fast-agent with Gemini, the ip_intel MCP server and the ssh-triage skill
to triage an sshd auth log and print a BLOCK / WATCH / IGNORE report.

Run with:  uv run app.py [path/to/auth.log]   (default: sample_logs/auth.log)
"""

import asyncio
import sys
from pathlib import Path

# Windows consoles default to cp1252, which crashes on the unicode characters
# fast-agent prints. Switch to utf-8 before fast-agent is imported.
sys.stdout.reconfigure(encoding="utf-8")
sys.stderr.reconfigure(encoding="utf-8")

from fast_agent import FastAgent  # noqa: E402

# parse_cli_args=False so fast-agent doesn't try to read our log path argument
fast = FastAgent("ssh-triage", parse_cli_args=False, quiet=True)


@fast.agent(
    name="triage",
    instruction=(
        "You are a SOC analyst assistant that triages SSH logs.\n\n{{agentSkills}}"
    ),
    model="google.gemini-3.6-flash",
    servers=["ip_intel"],
    skills=["skills"],
)
async def main():
    """Ask the agent to triage the log from the command line and print the report."""
    log_arg = sys.argv[1] if len(sys.argv) > 1 else "sample_logs/auth.log"
    # use the full path so the MCP server can find the file no matter where it runs
    log_path = Path(log_arg).resolve()
    if not log_path.exists():
        sys.exit(f"Log file not found: {log_path}")

    async with fast.run() as agent:
        report = await agent.triage.send(
            f"Use the ssh-triage skill to triage the SSH auth log at {log_path}"
        )
        print(report)


if __name__ == "__main__":
    asyncio.run(main())
