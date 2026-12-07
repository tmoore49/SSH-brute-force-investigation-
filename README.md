# SSH Brute Force Investigation (SOC-1112)

## Summary
I investigated an automated SSH brute force attack against my live Oracle Cloud server (soc-lab-1), working the same ticket on the Linux command line and in Splunk on different days.

## Environment
- Server: soc-lab-1, Ubuntu VM on Oracle Cloud (Chicago region)
- Logs: /var/log/auth.log, auth.log.1, auth.log.2.gz, auth.log.3.gz (SSH login activity)
- Tools: Linux command line (grep, zgrep, awk, sort, uniq, head, tail), Splunk Enterprise (index=main, sourcetype=linux_secure)

## Investigation Questions
1. How many "Invalid user" attempts hit the server?
2. What are the top five attacking IPs?
3. Which usernames were tried most?
4. Did anyone get in? ("Accepted" check)
5. When was the top IP first and last seen? (UTC)

## Findings: Linux vs. Splunk (different days on purpose)
| Question | Linux (Dec 5, 2026, Nov 10 to Dec 5 UTC) | Splunk (Dec 6, 2026, Nov 10 to Dec 6 UTC) |
|---|---|---|
| Invalid user attempts | 10,869 | 11,665 |
| Top attacking IP | 198.84.85.45 (248, auth.log only) | 2.57.121.25 (544) |
| Top username tried | admin (803, auth.log only) | admin (3,139) |
| Successful attacker logins | 0 | 0 |
| Top IP first / last seen | Dec 2, 20:17:53 to 20:20:12 UTC | Nov 10, 11:36 to Dec 6, 17:58 UTC |

The attack was still running on Dec 6, 2026, 26 days after the first attempt in my logs (Nov 10). This is an ongoing, automated campaign, not a one-time event.

## Key Commands
- Linux: `sudo grep "Invalid user" auth.log | grep -v sudo | awk '{print $8}' | sort | uniq -c | sort -nr | head -5`
- Splunk: `index=main sourcetype=linux_secure "Invalid user" NOT sudo | regex _raw="Invalid user" | rex " from (?<src_ip>\d+\.\d+\.\d+\.\d+)" | stats count by src_ip | sort -count | head 5`

## Verdict
Automated SSH brute force using generic default usernames (admin, user, test). No evidence any attacker gained access; all successful logins came from my own IP ranges using my SSH key.

## Severity & Response
- Severity: Low (key-only SSH stopped every attempt at preauth)
- Block the top attacking IPs
- Allowlist SSH (port 22) to my own IP ranges in the Oracle security list
- Install fail2ban to auto-ban repeat offenders

## Lessons Learned
- Always check rotated logs (auth.log.1, .2.gz, .3.gz), not just auth.log
- Filter out my own sudo commands with `grep -v sudo`
- Generic usernames (admin, user, test) that don't exist on my server, tried hundreds of times, point to an automated, opportunistic attack. A targeted attack would try my name or a company's names.
- One IP failing 248 times, and the same IPs coming back on different days, point to automated tools that keep trying.
- IPs that share the first two or three numbers come from the same provider range, not necessarily the same machine.
- "Invalid user ... [preauth]" means they were stopped at the door, but that alone isn't enough. To back up "no evidence of compromise": check every "Accepted" line in every file, match the SSH key fingerprint, and run `sudo sshd -T | grep passwordauthentication` to confirm passwords are off.
- A key fingerprint proves which key logged in, not who. Pair it with my own IP ranges and `who`.
- "First seen" means first seen in my available logs. The attack may have started before my oldest file.
- When allowlisting SSH by IP range (CIDR), include every range I log in from, or I lock myself out. fail2ban handles repeat offenders.

## Screenshots
### Linux (Dec 5, 2026)

**Q1 to Q3: counts, top IPs, top usernames**

![Linux Q1 to Q3](<SOC -1112_ Q1 top IP User Q2.png>)

**Q4 and Q5: accepted logins, password check, first and last seen**

![Linux Q4 and Q5](<Soc-111 Q4 Q5 clean logins sshd first and last seen.png>)

**Q3: top usernames, all four log files**

<img width="1866" height="1000" alt="Linux top user  Q3 " src="https://github.com/user-attachments/assets/cc353454-d69b-46ed-82e6-eb628d43625a" />


**Attacker lookup: whois on 2.57.121.25**

<img width="1920" height="1080" alt="SOC -1112_ who is 2 57 121 25 " src="https://github.com/user-attachments/assets/952d5cb3-c842-4052-827d-4b63119f85e3" />

### Splunk (Dec 6, 2026)

**Q1: invalid user count**

![Splunk Q1](<report SOC -1112 Q1.png>)

**Q2: top 5 attacking IPs**

![Splunk Q2](<report Soc -1112 Q2 top 5 IP.png>)

**Q3: top usernames**

![Splunk Q3](<top usernames.png>)

**Q4: accepted logins (my IPs redacted)**

![Splunk Q4 accepted logins](<SOC -1112 accepted logins.png>)

**Q4: SSH key fingerprint check**

![Splunk Q4 key fingerprint](<SOC -112 Q4 key fingerprint check.png>)

**Q4: no failed logins from my IP**

![Splunk no failed logins](<no failed logins.png>)

**Q5: first and last seen for 2.57.121.25**

![Splunk Q5](<last seen and first.png>)
