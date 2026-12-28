# Recommended tools

[Polska wersja](pl/tools.md) | [All guides](README.md)

SableWarden watches your site from the front. It cannot see your code, your keys or your server. These free tools can. You do not need all of them: **start with the first three**, one evening is enough.

We get nothing for recommending them, and we are not connected with any of these projects.

| What you want to know | Tool | Licence | Did we run it? |
|---|---|---|---|
| **1. Is there a key in my code or its history?** | [Betterleaks](https://github.com/betterleaks/betterleaks) | MIT | Yes. It found two keys in a file that had been deleted. |
| **2. Do my packages have known holes?** | [OSV-Scanner](https://github.com/google/osv-scanner), or `npm audit` for JavaScript | Apache 2.0 | `npm audit` yes. OSV-Scanner only started, because its database was blocked where we tested. |
| **3. Can I get my data back?** | [restic](https://github.com/restic/restic) | BSD | Yes, a copy and a restore. |
| **Are my GitHub workflows safe?** | [zizmor](https://github.com/zizmorcore/zizmor) | MIT | Yes. It found every mistake that we planted, and three small ones of ours. |
| **Are there typical mistakes in my code?** | [Opengrep](https://github.com/opengrep/opengrep) | LGPL 2.1 | Yes. It found SQL injection and command injection in a test app. |
| **What does my site look like from outside?** | [ZAP](https://github.com/zaproxy/zaproxy) | Apache 2.0 | No |
| **Is my own Linux server set up well?** | [Lynis](https://github.com/CISOfy/lynis) | GPL 3.0 | Yes, on a test machine. |
| **Which addresses attack others?** | [CrowdSec](https://github.com/crowdsecurity/crowdsec) | MIT | No |
| **Is my site up right now?** | [Uptime Kuma](https://github.com/louislam/uptime-kuma) | MIT | No |
| **Where do I keep passwords?** | [KeePassXC](https://github.com/keepassxreboot/keepassxc) on your computer, or the password manager that you already use | GPL | No |

## Before you install anything

**Tools for security get attacked too.** In March 2026 attackers replaced published versions of the scanner Trivy and of Checkmarx's scanner for GitHub, and the false versions stole keys from the machines that ran them. [Warning from the Cyber Security Agency of Singapore](https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-001/)

* Install only from the project's own page, linked above.
* Run scanners where there are no production keys.
* In GitHub workflows, pin every action to a full commit, not to a version such as `v4`.
* Wait a few days before you take a new version, unless it repairs a hole.

## The first three

**1. Keys.** Install with `brew install betterleaks` or `pipx install betterleaks-cli`, then run it in the folder of your project:

```bash
betterleaks git .
```

It also reads old commits. Some results are false alarms, for example passwords in tests. In our own repository all seven were. A real key must be **replaced**, because deleting it from the code does not help. Do not add `-a` without thinking: it uses the keys that it finds to ask their owners whether they still work.

**2. Packages.** For JavaScript nothing has to be installed:

```bash
npm audit
```

For other languages install [OSV-Scanner](https://github.com/google/osv-scanner/releases) and run:

```bash
osv-scanner scan source -r .
```

On GitHub, turn on Dependabot instead, and it tells you by itself.

**3. A copy.** Keep it in another place than the server, with a password that you also keep elsewhere. Without the password nobody can open the copy, not even you.

```bash
restic -r /path/to/backup init
```

```bash
restic -r /path/to/backup backup /path/to/data
```

A copy counts only when you have restored it once:

```bash
restic -r /path/to/backup restore latest --target /tmp/restored
```

Do not copy the files of a running database. Export it first, for example with `pg_dump`, and copy the export.

## The rest

**Workflows.** Install with `pipx install zizmor`:

```bash
zizmor .
```

**Code.** Download Opengrep from its [releases](https://github.com/opengrep/opengrep/releases). The rules are separate and free for your own use. Choose the folder of your language:

```bash
git clone --depth 1 https://github.com/opengrep/opengrep-rules ../opengrep-rules
```

```bash
opengrep scan -f ../opengrep-rules/javascript .
```

It finds typical mistakes. It does not know who may see which record, so that you must still [check yourself](website.md).

**Your site.** This looks at pages without attacking them. Use it only on a site that is yours:

```bash
docker run --rm -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://example.com
```

The Scout in SableWarden does a smaller check of the same kind.

**Your server.** It only reads and gives advice. Do not chase the number of points, read the warnings:

```bash
sudo lynis audit system
```

## Together with SableWarden

* **CrowdSec and Fail2ban** read logs. Give them the log of the web server that stands **in front of** SableWarden. In the log of your app every visitor can have the address of SableWarden, and the tool would block SableWarden itself.
* **CrowdSec shares** the addresses that it caught, the time and the reason with its network. In return you get a list of attackers. SableWarden sends nothing to anybody unless you set it up.
* **Scanners look like attackers.** When you test your own site, SableWarden will report you and, with blocking on, may block you. That is a good test of both.
* **Forms.** Against accounts made by programs, see [Junk accounts](junk-accounts.md).

## What we left out

* **Trivy.** A good scanner that got a safe version after the attack. For a small project OSV-Scanner does the same job, and one tool less is one risk less.
* **Gitleaks.** Its author has moved to Betterleaks and adds only security patches to the old one.
* **Attack tools** such as sqlmap. In the hands of a beginner they can damage a database.

Checked on 28 December 2026. Tools change, so if something here is out of date, [tell us](https://github.com/SableWarden/sablewarden/issues).
