# When you are attacked

[All guides](README.md)

Stay calm. Someone tries every site on the internet every day. The question is whether they got in.

## Start with your logs

SableWarden reads the logs of nginx, Apache and Caddy, also when it was not running during the attack:

```bash
sablewarden check /var/log/nginx/access.log*
```

It lists secret files that your site answered, sign ins that may have worked and the addresses behind them. If SableWarden was running at that time, its decoys are in the list too, and their secrets are false. Logs hold no forms and no headers, so a clean result is not proof that nobody got in.

### Was it an address that somebody warned about?

Download a list and give it to `check`. It can be a text file with one address or range a line, or a CSV file with a column named `value`, `ip` or `address`. This is the one of [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections), which names the publisher of each entry:

```bash
curl -fsSLO https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/HEAD/iocs/indicators.csv
```

```bash
sablewarden check -list indicators.csv /var/log/nginx/access.log*
```

**A match is a hint, not proof.** Addresses change hands, and a VPN or a company shares one between many people. So `check` also says whether that visitor attacked you, and a match alone never puts anybody on the block list. No match proves little too, because attackers change addresses.

To ask only about ARTEX, with many sources at once, look at [HaveIBeenArtexed](https://github.com/ferlosec/haveibeenartexed).

## What the alert means

| You see | It usually means | Do |
|---|---|---|
| A scanner, missing pages, one decoy | Everyday noise | Nothing, or block the address for an hour |
| Several kinds of attack from one visitor | Someone is testing your site | Run the Scout, repair what it finds |
| Many refused logins | Password guessing | Limit attempts, look for successful logins from the same address |
| A planted credential was used | An attacker took a fake secret and tried it | Block the attack in the panel, then go through the list below |

A decoy proves that someone was looking. It does not prove that they got in.

## Did they get in?

Look in the log of your app, for the addresses that SableWarden names and the hours around the alert:

- [ ] Successful logins, new accounts, new admins
- [ ] Changed or new files on the server, unknown processes and scheduled tasks
- [ ] Large downloads or many answers with status 200 to that address
- [ ] New keys, deploys or changed settings at GitHub, hosting and cloud
- [ ] Unusual cost at the cloud or AI provider

## If you think they did

1. **Write down the time and what you see.** Keep the logs, copy them to another place. Do not delete anything yet.
2. **Close the way in.** Put the site into maintenance mode or block access from outside. If you can, keep a copy of the server's disk.
3. **Replace all secrets** that the server could read, not only the ones that you know are stolen. Do it from a clean computer. Sign everyone out.
4. **Build the server again** from clean code and repair the mistake first. Cleaning an infected server rarely works.
5. **Check the backup** before you restore it. It can already hold the attacker's files.
6. **Tell people.** If personal data may have leaked and you fall under the GDPR, you usually have 72 hours to notify the authority. Ask a lawyer early.
7. **Get help.** Your hosting provider and the national CERT can help. SableWarden writes the [report](integrations.md) for you, and you add what only you know. In Poland report it at [incydent.cert.pl](https://incydent.cert.pl). In the USA use [ic3.gov](https://www.ic3.gov).

Never attack back. The address often belongs to another victim, and it is illegal in most countries.

## Prepare today, in 15 minutes

- [ ] A list of all important accounts and who can reach them
- [ ] A list of all keys and where to replace them
- [ ] The phone number or email of someone who can help
- [ ] A tested backup
- [ ] Two sentences that you would send to your users
