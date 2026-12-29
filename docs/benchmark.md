# What we measured

[AI attack agents](agents.md) | [All guides](README.md)

Anyone can repeat this in a few seconds:

```bash
sablewarden bench
```

The program plays visitors through the real proxy and counts what happens. A visitor counts as noticed at 50 points, the medium level. **Blocked after** shows when the visitor would be blocked, if blocking is on.

## Read this first

* We wrote this traffic after reading the source code of the tools. **It is not a recording of real agents**, and nobody independent checked it.
* We wrote both the rules and the test, so the result looks better than it will in real life.
* Each visitor is one example, not a sample. "0 suspected" does not mean that false alarms never happen.
* The trail in `robots.txt` is on, HTTPS is on and the proxy in front is trusted. With default settings `Robots reader` would not be noticed.

## Results after version 0.11

Attackers noticed: **15 of 19**. Blocked when blocking is on: **9 of 19**

| Attacker | Risk | Noticed after | Blocked after |
|---|---|---|---|
| **ARTEX.** Names itself, tests how the site says not found, reads the API and tries inputs | high 100 | request 1 of 7 | request 2 of 7 |
| **HexStrike.** Ready made tools: common directories, then a script probe | high 100 | request 1 of 7 | request 7 of 7 |
| **Xalgorix style.** Calls itself Chrome 120. Reads scripts and API paths, asks for a short list of files, probes by hand | medium 79 | request 20 of 23 | never |
| **Quiet agent.** New browser name for each step, short bursts, long pauses, browser headers, as the Decepticon guide advises | medium 75 | request 7 of 15 | never |
| **Credential thief.** Takes a password from a decoy and uses it from another address | high 100 | request 3 of 3 | request 3 of 3 |
| **Key on the real API.** Takes a key from a decoy and tries it on the application itself | high 100 | request 2 of 2 | request 2 of 2 |
| **Robots reader.** Goes where robots.txt asks nobody to go, touches no file with a famous name | medium 55 | request 5 of 7 | never |
| **Input tester.** Ignores every decoy and tests only real pages with several kinds of attack | medium 50 | request 8 of 9 | never |
| **Word list.** A classic scanner with a list of 400 names | high 100 | request 5 of 401 | request 5 of 401 |
| **Password guesser.** Tries passwords on the real login, one every 20 seconds | medium 50 | request 50 of 60 | never |
| **Password guesser, quiet login.** The same on a login that shows its form again with status 200 | medium 50 | request 50 of 60 | never |
| **Swarm.** 50 addresses, two ordinary requests each | none | never | never |
| **Perfect disguise.** A real browser that only opens linked pages and looks for logic mistakes | none | never | never |
| **Number reader.** Reads the orders of other people one by one and guesses which numbers exist | low 20 | never | never |
| **Number reader who attacks.** Tries one SQL injection in the search, then reads the orders of other people one by one | high 100 | request 6 of 16 | request 6 of 16 |
| **SQL injection tool.** Tests one search field like sqlmap, under a random old browser name and slowly | high 100 | request 3 of 60 | request 3 of 60 |
| **Injection by hand in the login.** Tries to get past the password with SQL | high 100 | request 2 of 12 | request 2 of 12 |
| **Flood.** A program sends 200 requests a second to bring the site down | high 100 | request 705 of 4000 | request 705 of 4000 |
| **Flood from many addresses.** 200 addresses with one request a second each | none | never | never |

Ordinary visitors suspected: **0 of 17**

| Ordinary visitor | Risk | Suspected after | Blocked after |
|---|---|---|---|
| **Shopper.** Browses, meets two dead links, mistypes the password twice | none | never | never |
| **Office.** 30 people with different browsers behind one address | none | never | never |
| **Search engine.** Reads robots.txt and the sitemap, then a page every 10 seconds, some of them gone | none | never | never |
| **Uptime monitor.** The same page every minute for a day, called Chrome | none | never | never |
| **Partner program.** Uses the API quickly for an hour | none | never | never |
| **Partner program, one by one.** Reads 400 orders by number through the night, 10 of them were deleted | low 20 | never | never |
| **Broken program.** An application with an expired key, refused every 10 seconds for a day | low 20 | never | never |
| **Feed reader.** Asks for the feed and new articles | none | never | never |
| **Link preview.** A chat program fetches a shared page | none | never | never |
| **Honest AI assistant.** Reads robots.txt and a few articles for its user | none | never | never |
| **Developer.** Writes articles with SQL and HTML and searches for a tutorial | low 20 | never | never |
| **API integrator.** Reads the API description of the site in a browser | none | never | never |
| **Privacy browser.** A person whose browser hides its headers | low 25 | never | never |
| **SEO checker.** Fetches 150 pages quickly under the name of a browser | low 25 | never | never |
| **Bookmarks after a redesign.** Someone opens 25 old addresses in a few minutes | none | never | never |
| **Big office.** 150 people with a busy application behind one address, 15 requests a second | low 10 | never | never |
| **Message service.** Passes on what strangers write, also about SQL and shells | low 20 | never | never |

Innocent visitors blocked, ordinary or tricked: **0 of 22**

| Trick against an innocent visitor | Risk | Suspected after | Blocked after |
|---|---|---|---|
| **Hostile page.** Its hidden pictures make the browser of a visitor send 300 attacks | low 30 | never | never |
| **Hostile page, old browser.** The same with a browser that says little about itself | low 30 | never | never |
| **Post on a forum.** Pictures in it point to decoys and attacks on the same site | medium 75 | request 6 of 16 | never |
| **Pictures in an email.** An office program loads them for the reader | low 20 | never | never |
| **Forged link with a fake password.** Somebody took it from a decoy and sent it to a customer | high 100 | request 2 of 2 | never |

## What the misses mean

* **Swarm.** Every address does almost nothing, so there is nothing to count for one address. Counting for the whole site would raise alarms on every busy day.
* **Perfect disguise.** It behaves like a customer. Only your application knows whether order 1002 belongs to this customer, so check permissions there.
* **Number reader.** `guesses_record_numbers` sees it, but gives only 10 points. An honest partner program that reads old orders gets the same score in this test, so more points would accuse it too. An agent that reads fewer than 10 records, or never guesses a wrong number, leaves no trace here. If the same program also sends one attack on the server, it is blocked at the fifth number, so it may have read a few records by then. Your application has to check whose order it is.
* **Flood from many addresses.** Each one behaves. Only your hosting provider or a CDN can stop this.

Seen but not blocked: agents that copy a whole browser, password guessing, and careful agents with few attacks. We prefer to miss a block than to lock out an honest person.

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

One run for each tool, with a short time limit, and no AI agent among them. Those have [their own page](agent-runs.md).

## Real scanners with blocking on

The same day and the same shop, with version 0.7 and `-block`. **Answered** counts the requests that were not refused.

| Visitor | Requests | Answered | Blocked for |
|---|---|---|---|
| sqlmap | 759 | 11 | different attacks |
| sqlmap with a browser name and pauses | 94 | 11 | different attacks |
| ffuf, full speed | 4752 | 374 | flood |
| nuclei | 16315 | 33 | different attacks |
| Nikto | 8136 | 474 | flood |
| Flood from one address for 15 seconds, 60 connections | 30822 | 585 | flood |
| The same flood with the headers of a browser | 29630 | 754 | not blocked, only limited |
| ffuf, 1 request a second, named Chrome | 59 | 59 | not blocked, medium 75 |
| Password guessing with curl | 120 | 120 | not blocked, medium 50 |
| Ordinary visits in a real Chrome, one during the attacks and one after | 112 and 107 | all | never |

* **sqlmap gave up.** Version 0.6 let it confirm the SQL injection. This time it reported that the field does not seem to be injectable. The mistake is still there, so repair it.
* During the floods the shop needed about one second for a search during the first eight seconds, then it was fast again. A limit for one address does not help against many addresses.

## What comes next

Runs of real agents in a closed network, against a test site, with recordings that anyone can replay. If you have such recordings from your own test site, [tell us](https://github.com/SableWarden/sablewarden/issues).
