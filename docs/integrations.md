# Reports and other security tools

[Polska wersja](pl/integrations.md) | [All guides](README.md)

Everything here is made on your server. SableWarden sends none of it anywhere.

## A report for a CERT, hosting provider or auditor

Open an incident in the panel and press **Download report**, or:

```bash
sablewarden report -client 203.0.113.7 > incident.md
```

Add `-language pl` for Polish. The report holds a summary, all addresses of the attack, the course of events, MITRE ATT&CK techniques, checksums of the logs and a list of what you still have to fill in. It also says what it cannot know, above all whether the attacker got in.

It holds IP addresses, so send it only to people who need it. In Poland use [incydent.cert.pl](https://incydent.cert.pl).

## Files for other tools

```bash
sablewarden export -format stix > sablewarden.json
```

| Format | For | Holds |
|---|---|---|
| `stix` | Threat sharing platforms that read STIX 2.1, such as MISP or OpenCTI | Proven attackers only |
| `csv` | A spreadsheet or a script | Proven attackers only |
| `ecs` | A SIEM, one JSON object in each line, Elastic Common Schema | All findings |

`-since 24h` limits the time.

**Proven** means that the address used a planted credential, received one that was later used, or named itself as an AI attack tool and also reached 80 points. Private addresses and people who may have followed a forged link are left out. In STIX an address is valid for 7 days, because its next owner is innocent, and the file is marked TLP:AMBER.

Check the list before you block from it. An address can belong to a whole office or a mobile network.

## Live findings in a SIEM

Set `"ecs_log": true` or `SABLEWARDEN_ECS_LOG=true`. New findings also go to `events.ecs.jsonl` in the data folder. Point your log collector at that file. It changes files at 10 MB.

## Not checked

The STIX file passes the official OASIS validator without errors. We have not imported it into MISP or OpenCTI, and have not connected the ECS log to a real SIEM. Tell us if something does not fit.
