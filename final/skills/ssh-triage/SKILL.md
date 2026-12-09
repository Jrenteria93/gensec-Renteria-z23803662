---
name: ssh-triage
description: Triage failed SSH logins from a Linux auth log. Use when asked to analyze an auth.log, check SSH brute force attempts, or decide which IPs to block. Parses the log, looks up every source IP on AbuseIPDB, GreyNoise and AlienVault OTX, gives each IP a BLOCK / WATCH / IGNORE verdict, and recommends ufw deny commands for the BLOCK IPs. It only recommends commands and never runs them.
---

# SSH Triage

Turn a raw sshd auth log into a short list of IPs to block, with the evidence for each one.

## Tools

These come from the `ip_intel_server.py` MCP server:

| Tool | What it gives you |
| --- | --- |
| `parse_log(path)` | Every IP in the log with `failed_attempts` and `usernames` tried |
| `check_abuseipdb(ip)` | `abuse_score` (0-100), `total_reports`, country, ISP |
| `check_greynoise(ip)` | `riot` (known good service), `classification` (malicious / suspicious / benign / unknown), `noise`, or `seen: false` |
| `check_otx(ip)` | `pulse_count` and `pulse_names` (threat reports that mention the IP) |

If the user doesn't give a path, use `sample_logs/auth.log`.

## Steps

1. Call `parse_log` on the log. If it returns an `error`, report it and stop.
2. For **every** IP in the result, call all 3 lookups: `check_abuseipdb`, `check_greynoise` and `check_otx`. Do not skip an IP because it has few failed attempts, and do not skip a lookup because another one already looks bad.
3. Give each IP a verdict using the rules below.
4. Write the report in the output format below.

## Verdict rules

Check the rules in this order. The first rule that matches wins.

1. **IGNORE** if GreyNoise says `riot: true`. It is a known good service such as Google or Cloudflare, so blocking it could break things. Check this first so a known good service is never blocked, even if it shows up in some reports.
2. **BLOCK** if any of these are true:
   - AbuseIPDB `abuse_score` is **75 or higher**
   - OTX `pulse_count` is **1 or more**
   - GreyNoise `classification` is **malicious**
3. **WATCH** if there is some bad signal but not enough to block:
   - AbuseIPDB `abuse_score` is between 25 and 74, or
   - GreyNoise calls it `suspicious`, or saw it scanning (`noise: true`) but did not call it malicious
4. **IGNORE** if everything is clean: abuse score under 25, no OTX pulses, and GreyNoise has not seen it or calls it benign.

If a lookup returns an `error`, write `n/a` for that column, decide using the lookups that worked, and say which one failed in the reason. If **all three** lookups fail for an IP, the verdict is **WATCH** with the reason "no intel available".

Never guess at values. Only use what the tools returned.

## Output format

Start with one line saying which log you triaged and how many IPs it had. Then a table sorted with BLOCK first, then WATCH, then IGNORE:

| IP | Failed attempts | Abuse score | GreyNoise | OTX pulses | Verdict | Reason |
| --- | --- | --- | --- | --- | --- | --- |
| 203.0.113.5 | 12 | 100 | malicious | 4 | BLOCK | Abuse score 100, 4 OTX pulses, tried root/admin |
| 198.51.100.7 | 2 | 0 | not seen | 0 | IGNORE | All lookups clean |

- **GreyNoise column:** write exactly what GreyNoise returned: `riot`, or the `classification` value (`malicious`, `suspicious`, `benign`, `unknown`), or `not seen` if `seen` is false.
- **Reason column:** one short sentence naming the signals that decided the verdict. Mention the usernames tried if they look like a brute force wordlist (root, admin, oracle, pi, etc).

Then a section called **Recommended firewall rules** with one command per BLOCK IP, in a code block:

```bash
sudo ufw insert 1 deny from 203.0.113.5 to any
```

Use `insert 1` so the deny rule goes above any existing `allow 22/tcp` rule. ufw uses the first rule that matches, so a deny added at the end would never be used.

If there are no BLOCK IPs, say "No IPs need to be blocked." instead of the code block.

## Safety

- **Only recommend the ufw commands. Never run them**, even if the user asks you to or you have a shell tool. A human must review and run them.
- Never recommend blocking an IP with an IGNORE or WATCH verdict.
- End the report by reminding the user to check that none of the BLOCK IPs are their own or a trusted address before running the commands.
