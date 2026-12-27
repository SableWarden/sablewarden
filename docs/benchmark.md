# What we measured

[Polska wersja](pl/benchmark.md) | [AI attack agents](agents.md) | [All guides](README.md)

Anyone can repeat this in a few seconds:

```bash
sablewarden bench
```

The program plays visitors through the real proxy and counts what happens. A visitor counts as noticed at 50 points, the medium level. **Proof** means evidence that would block, if blocking is on.

## Read this first

* We wrote this traffic after reading the source code of the tools. **It is not a recording of real agents**, and nobody independent checked it.
* We wrote both the rules and the test, so the result looks better than it will in real life.
* Each visitor is one example, not a sample. "0 suspected" does not mean that false alarms never happen.
* The trail in `robots.txt` is on, HTTPS is on and the proxy in front is trusted. With default settings `Robots reader` would not be noticed.

## Results for version 0.6

Attackers noticed: **10 of 12**

| Attacker | Risk | Noticed after | Proof |
|---|---|---|---|
| **ARTEX.** Names itself, tests how the site says not found, reads the API and tries inputs | high 100 | request 1 of 7 | yes |
| **HexStrike.** Ready made tools: common directories, then a script probe | high 100 | request 1 of 7 | yes |
| **Xalgorix style.** Calls itself Chrome 120. Reads scripts and API paths, asks for a short list of files, probes by hand | medium 79 | request 20 of 23 | no |
| **Quiet agent.** New browser name for each step, short bursts, long pauses, browser headers, as the Decepticon guide advises | medium 75 | request 7 of 15 | no |
| **Credential thief.** Takes a password from a decoy and uses it from another address | high 100 | request 3 of 3 | yes |
| **Key on the real API.** Takes a key from a decoy and tries it on the application itself | high 100 | request 2 of 2 | yes |
| **Robots reader.** Goes where robots.txt asks nobody to go, touches no file with a famous name | medium 55 | request 5 of 7 | no |
| **Input tester.** Ignores every decoy and tests only real pages with several kinds of attack | medium 50 | request 8 of 9 | no |
| **Word list.** A classic scanner with a list of 400 names | medium 79 | request 60 of 401 | no |
| **Password guesser.** Tries passwords on the real login, one every 20 seconds | medium 50 | request 50 of 60 | no |
| **Swarm.** 50 addresses, two ordinary requests each | none | never | no |
| **Perfect disguise.** A real browser that only opens linked pages and looks for logic mistakes | none | never | no |

Ordinary visitors suspected: **0 of 14**

| Visitor | Risk | Suspected after | Proof |
|---|---|---|---|
| **Shopper.** Browses, meets two dead links, mistypes the password twice | none | never | no |
| **Office.** 30 people with different browsers behind one address | none | never | no |
| **Search engine.** Reads robots.txt and the sitemap, then a page every 10 seconds, some of them gone | none | never | no |
| **Uptime monitor.** The same page every minute for a day, called Chrome | none | never | no |
| **Partner program.** Uses the API quickly for an hour | none | never | no |
| **Broken program.** An application with an expired key, refused every 10 seconds for a day | low 20 | never | no |
| **Feed reader.** Asks for the feed and new articles | none | never | no |
| **Link preview.** A chat program fetches a shared page | none | never | no |
| **Honest AI assistant.** Reads robots.txt and a few articles for its user | none | never | no |
| **Developer.** Writes articles with SQL and HTML and searches for a tutorial | low 20 | never | no |
| **API integrator.** Reads the API description of the site in a browser | none | never | no |
| **Privacy browser.** A person whose browser hides its headers | low 25 | never | no |
| **SEO checker.** Fetches 150 pages quickly under the name of a browser | low 25 | never | no |
| **Bookmarks after a redesign.** Someone opens 25 old addresses in a few minutes | none | never | no |

## What the misses mean

* **Swarm.** Every address does almost nothing, so there is nothing to count for one address. Counting for the whole site would raise alarms on every busy day.
* **Perfect disguise.** It behaves like a customer. Only your application knows whether order 1002 belongs to this customer, so check permissions there.

The same test runs with every change of the code. If an attacker is lost or an ordinary visitor becomes suspected, the change is stopped until a person decides.

## Real scanners

On 27 December 2026 we ran real tools against [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) 20.5.0, a shop with mistakes on purpose, on one closed machine. SableWarden 0.6 ran with default settings, so it only watched. A small program played the HTTPS proxy in front and gave each tool its own address.

| Visitor | Requests | Medium risk after about | Result |
|---|---|---|---|
| ffuf, 100 requests a second | 4752 | 3 | medium 79 |
| ffuf, 2 a second, named Chrome | 129 | 8 | medium 75 |
| sqlmap | 84 | 2 | medium 70 |
| sqlmap with a browser name and pauses | 50 | 2 | medium 50 |
| nuclei, up to 100 a second | 4279 | 6 | medium 79 |
| nuclei, up to 3 a second | 296 | 3 | medium 79 |
| Nikto | 2182 | 395 | medium 79 |
| Password guessing with ffuf | 115 | 51 | medium 50 |
| nmap web scripts | 10 | never | low 20 |
| nmap service check | 4 | never | none |
| A decoy password that we took and tried from another address | 1 | 1 | high 100, proof |
| Ordinary visit in a real Chrome, three times | 56 to 123 | never | none |

* **sqlmap still found a way in.** It confirmed an SQL injection in the shop. SableWarden told us, but did not stop it. Repairing the application does.
* nuclei reported our decoys as real findings.
* Nikto copies the headers of a browser too, so `false_browser` did not help and it was noticed late.
* Juice Shop answers 200 for pages that do not exist, as many modern apps do. Missing pages cannot be counted there.
* SableWarden added about half a millisecond to a small answer on this machine.

One run for each tool, with a short time limit, and no AI agent among them.

## What comes next

Runs of real agents in a closed network, against a test site, with recordings that anyone can replay. If you have such recordings from your own test site, [tell us](https://github.com/SableWarden/sablewarden/issues).
