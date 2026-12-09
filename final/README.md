# SSH Triage Agent

A fast-agent app that triages failed SSH logins from a Linux `auth.log`. A Gemini agent reads the log, looks up each source IP on **AbuseIPDB**, **GreyNoise** and **AlienVault OTX**, and gives every IP a **BLOCK / WATCH / IGNORE** verdict. It prints a report table and the `ufw` commands to block the bad IPs.

| File | Purpose |
| --- | --- |
| `app.py` | fast-agent app (Gemini `gemini-3.6-flash`), sends the triage request and prints the report |
| `ip_intel_server.py` | MCP server (stdio) with tools `parse_log`, `check_abuseipdb`, `check_greynoise`, `check_otx` |
| `log_parser.py` | Parses an sshd auth log into failed attempts and usernames per IP |
| `skills/ssh-triage/SKILL.md` | Agent skill with the triage steps, verdict rules and report format |
| `fastagent.config.yaml` | Model and MCP server config, passes the API keys to the server |
| `sample_logs/auth.log` | Demo log: 5 real attacker IPs from the AbuseIPDB blacklist plus 8.8.8.8 as a clean IP |

## Setup

You need 4 free API keys, set as environment variables. They are never stored in the code.

| Variable | Where to get it |
| --- | --- |
| `GOOGLE_API_KEY` | https://aistudio.google.com/apikey |
| `ABUSEIPDB_API_KEY` | https://www.abuseipdb.com/account/api |
| `GREYNOISE_API_KEY` | https://viz.greynoise.io/account/api-key |
| `OTX_API_KEY` | https://otx.alienvault.com/api |

PowerShell:

```powershell
$env:GOOGLE_API_KEY = "..."
$env:ABUSEIPDB_API_KEY = "..."
$env:GREYNOISE_API_KEY = "..."
$env:OTX_API_KEY = "..."
```

bash:

```bash
export GOOGLE_API_KEY=... ABUSEIPDB_API_KEY=... GREYNOISE_API_KEY=... OTX_API_KEY=...
```

## Run

```bash
uv sync                          # install dependencies
uv run app.py                    # triage sample_logs/auth.log
uv run app.py /var/log/auth.log  # triage another log
```

To test only the parser: `uv run log_parser.py sample_logs/auth.log`

## Limitations

- **Free tier rate limits.** AbuseIPDB, GreyNoise, OTX and Gemini all limit free accounts. Each IP uses 3 lookups, so a big log can run out of daily quota. A lookup that fails shows as `n/a` in the report.
- **Only sshd failed logins.** The parser only reads `Failed password` and `Invalid user` lines. Other attacks are missed, such as failed public keys or `Disconnected ... [preauth]` scans.
- **Depends on Gemini following the skill.** The verdicts come from the model applying the rules in `SKILL.md`, not from code, so it can make mistakes. Check the evidence in the table.
- **Only recommends ufw commands, never runs them.** A person has to review the BLOCK IPs, check that none of them are their own or trusted addresses, and run the commands.
