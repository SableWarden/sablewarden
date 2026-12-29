# Threat model

[All guides](README.md)

What SableWarden protects, from whom, and how it can fail itself. Written for people who decide whether to trust it.

## What it is for

It stands in front of a web application, notices attackers early and keeps evidence. It is not a WAF and does not repair the application.

| Attacker | Noticed | Stopped |
|---|---|---|
| Agent or scanner with a known name | Yes | Usually after two attacks on the server or five other attack requests, if blocking is on |
| SQL injection tool | Yes | After two different attempts, if blocking is on |
| Agent that hides its name | Usually, by decoys or behaviour | After two attacks on the server if it gives itself away as a program, or after it uses a planted credential |
| Thief of a planted credential | Yes, also from another address | Yes, if blocking is on |
| Slow password guessing on the real login | Yes, from 20 refused logins in an hour, if the [answer of the application is recognised](logins.md) | No, limit it in the application |
| Program that reads the records of others by number, such as `/orders/7` | Only as a hint with 10 points, when it tries 10 numbers and guesses at least 3 wrong | When the same program also sent an attack, such as SQL injection, and then after 5 numbers. With `-gaps` also when it uses the planted password that it finds beside a missing record. Check in the application whose record it is |
| One attack spread over very many addresses | Only with a shared credential or tool name | No |
| Person or agent with a real browser that touches nothing suspicious | No | No |
| Flood from one address | Yes | Yes, if blocking is on |
| Flood from many addresses, or one that fills your connection | No | No, use your hosting provider or a CDN |
| Attack on something other than the website, for example SSH or a stolen laptop | No | No |

## Attacks on SableWarden itself

| Danger | What limits it | What remains |
|---|---|---|
| Links, pictures or a hostile page make an innocent browser send attacks | Only requests that a browser cannot send for a stranger count towards a block. A hostile page has its own request limit, so it cannot use up that of its victim. | The visitor can look suspicious in the panel. A mail or office program that we do not know could be mistaken for an attack tool |
| Someone makes a search engine, GitHub or an SMS gateway send attacks, so that it is blocked | Search engines are recognised through DNS. Text in messages never blocks. | Smaller services that open links can be blocked for 15 minutes, after only two links with attacks on the server. Make an exception for the ones you need |
| An attacker shares an address with innocent people, for example an office, a mobile network or a VPN | Blocks are short, and you can make exceptions | **Everyone behind that address is blocked with them** |
| An unknown proxy or CDN stands in front, so everyone has one address | Without `trusted_proxies`, forwarded visitors are never blocked and the log warns | If the list is not complete, a block can close the site for many |
| Many addresses use up the limit of blocks | One network gets a fifth of the places, and proof replaces weaker blocks | A large botnet can still fill them |
| Many alerts hide the one that matters | The last message says that alerts stop for a while | Look at the panel then |
| Expensive or very slow requests | Limits on size, speed and open uploads for each address | Many addresses together |
| A false address in `X-Forwarded-For` | Accepted only from `trusted_proxies` | A wrong setting makes every address worthless |
| Many false visitors fill the memory | Fixed limit of remembered visitors | Old visitors are forgotten during a flood |
| Many findings fill the disk and push out old evidence | Logs change files at a fixed size, and one network can add only so many findings in an hour | Many networks can still do it, so copy evidence early |
| Hostile text in logs, panel, alerts, reports or the AI | Cleaned, escaped and passed as data | A person can still believe a lie in a user agent |
| Someone opens the panel | Local address and password | Anyone with access to the server account |
| Someone reads the data folder | Files are readable only by their owner | The secret inside can create valid decoy passwords |
| SableWarden stops | Your service manager starts it again | In front of the site: it is unreachable in the meantime. [Beside it](beside.md): it works, without protection |
| Invented data from the [false back office](office.md) is published as a leak | It is off by default, and the findings show where the data came from | You may have to explain it in public |
| An attacker breaks into the false copy | It runs only when you start one, and only proven attackers get there | **It is as safe as its separation.** With a way to your network or real keys it makes things worse |
| An innocent person shares the address of an attacker in the false copy | Only proof leads there, and it ends with the block | They see invented data, and what they send, with their session cookie, reaches the copy |

## What an attacker learns from this repository

Everything except your secret: rules, limits and the paths of the decoy files. The secret is made on your server and decides what the planted passwords look like (length, characters, prefix) and which names stand beside them, so one pattern does not find them on every site. The path of the fake panel is chosen at random for each new installation, from words that are in this repository. An installation from version 0.8 or earlier keeps `/internal/legacy-admin` until you set `panel_path`. The paths of the files, such as `/.env`, are the same everywhere. An attacker who compares files from several addresses can still notice that the passwords differ. Slow and careful attackers gain most from reading the rules.

## Trust

* Only the Go standard library, no other packages in the program.
* No calls home and no account. The program contacts only your application, the alerts and the AI that you set up, and your own site when you run the Scout.
* No external audit yet. Report a problem as described in [SECURITY.md](../SECURITY.md).
