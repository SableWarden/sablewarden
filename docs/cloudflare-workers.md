# SableWarden on Cloudflare Workers

[All guides](README.md)

Does your app run on Cloudflare Workers, or do you have no Linux server for SableWarden? This is a small version that runs at Cloudflare itself. It stands in front of your app, shows decoys to attackers, recognises them and can block them. The free plan is enough to start.

> This version is new and needs more tests. We compared its decisions with the main program and ran it on one real site, [with these results](#what-we-measured). Start with blocking off and look at the logs. [Help us test it](https://github.com/SableWarden/sablewarden/issues/30)

## What it does

| | On a server | On Workers |
|---|---|---|
| Decoys and planted passwords | yes | yes |
| Decoys at names such as `/admin`, where your site has nothing | yes | [yes](#decoys-where-your-site-has-nothing) |
| Attack tools, SQL injection and other attacks | yes | yes |
| Blocking of proven attackers | yes | yes |
| A false back office for thieves | yes | [yes](#a-false-back-office) |
| Alerts to Discord, Telegram or a webhook | yes | yes |
| Panel and reports | yes | [a page with the last findings](#see-the-findings), no reports yet |
| Password guessing, search for hidden pages | yes | not yet |
| Floods | yes | use [the rule at Cloudflare](cloudflare.md) |

## Set it up

You need [Node.js](https://nodejs.org) 22.19 or newer and your domain at Cloudflare.

1. Get the files:

```bash
git clone https://github.com/SableWarden/sablewarden
```

```bash
cd sablewarden/hosting/cloudflare-worker
```

```bash
npm ci
```

2. Open `wrangler.jsonc` and remove the `//` before `routes`. Write your own domain there.
3. **Is your app a Worker too?** Remove the `//` before `services` and write the name of your Worker. **Is your app on an ordinary server?** Leave `services` as it is. The domain must be Proxied in the DNS settings (the orange cloud).
4. Put it online:

```bash
npx wrangler deploy
```

**Does your app have a custom domain?** Leave it as it is. A route goes before a custom domain, so SableWarden gets the requests first and nothing changes in your DNS or in your app. **Does your app have the same route?** Cloudflare may refuse it. Remove it from your app first.

5. **Check it.** Open your site. It must work as before. Then open `/.env` on your domain. You should see a settings file with fake passwords. The finding is in the dashboard, in the logs of the Worker `sablewarden`. Do you see your own page for missing files? Wait a minute and try again, because a new route needs a moment to reach all of Cloudflare.

**To undo everything,** run `npx wrangler delete`. Your site then answers as before.

## Close the side door

An app that is a Worker often has a second address that ends with `workers.dev`. An attacker who uses it goes around SableWarden. In the settings of your app put this into its own configuration and deploy it again:

```json
"workers_dev": false,
"preview_urls": false
```

If your app is on a server, let its firewall accept only [Cloudflare's addresses](cloudflare.md#three-things-that-people-forget).

## Alerts

Set one or more. Each command asks for the value, so it does not stay in a file:

```bash
npx wrangler secret put DISCORD_WEBHOOK
```

```bash
npx wrangler secret put ALERT_WEBHOOK
```

For Telegram set two: `TELEGRAM_TOKEN` and `TELEGRAM_CHAT`.

## See the findings

One page shows the last findings and the active blocks. It only reads and is off until you give it a key.

1. Make a key:

```bash
node -e "console.log(crypto.randomUUID())"
```

2. Save it. The command asks for the value:

```bash
npx wrangler secret put FINDINGS_KEY
```

3. Open `https://example.com/.sablewarden/YOUR-KEY` with your own domain and key.

With a wrong key your own app answers, so a stranger does not learn that the page exists.

* **The address is the password.** Anybody who has it sees the page, with the addresses of your visitors. Do not send it to anybody. It stays in the history of your browser and in your logs at Cloudflare.
* **Did somebody else see it?** Save a new key with the same command. The old address stops working.
* The page keeps the last 50 serious findings and the last 50 others, for up to 7 days.

## Decoys where your site has nothing

With `"GAPS": "on"` a program that asks for `/admin`, `/api/users` or `/config.json` finds a form or a short text with a planted password or key, but only when your app itself says 404. AI agents try such names on every site. With `"TRAP": "on"` you turn on `OFFICE` and `BLOCKING` too: then the password opens the false back office and closes your real site to whoever used it.

A program that tries one record number after another, such as `/api/orders/1004`, finds a planted password in the answer about a missing one. The status stays 404 and the words of your app stay. [More about it](reference.md#decoys-where-your-site-has-nothing)

* **People still see your own page.** So do search engines and other robots that say what they are, programs that send a key and programs that follow a link on your site.
* Asking alone never blocks anybody. Using the planted password does.
* **Does your app answer every address with its start page and status 200?** Then this does nothing. Many apps with one page do that, for example with `not_found_handling` set to `single-page-application`.
* Does a program of yours need the 404 at one of these names? Add the name to `DISABLED_DECOYS`.
* It has the same names and rules as [on a server](reference.md#decoys-where-your-site-has-nothing), where we also tried it with a small AI agent. On Workers only our tests used it so far.

Without `GAPS` too, a program that sends an attack on the server, such as SQL injection, and also tries 5 record numbers within an hour counts as proven, as on a server. Each copy of the Worker counts for itself, so a visitor whose requests reach different copies is noticed later or not at all.

## A false back office

With `"OFFICE": "on"` the planted passwords work: whoever signs in to the fake panel with one gets into a back office where everything is invented. An AI agent pays for every page that it reads there. With `BLOCKING` on, your real site is closed for the thief while the office stays open. [What is inside and what to think about first](office.md)

* **It uses your daily limit.** Every page is one request to the Worker and one or two to its memory. So one visitor gets at most 5,000 pages a day and all together 20,000, a fifth of the free plan. Then they see the form for signing in again.
* **You hear about it** in the logs and on [the page with findings](#see-the-findings): when somebody enters, and after 10, 100 and 1,000 pages. Alerts tell you about the stolen password once an hour.
* **`planted_credential_unconfirmed` right after somebody enters** is no second theft. The office gives its visitor a cookie with a planted key, and that key is recognised too.
* It was tested with scripts, also [on one real site](#what-we-measured), not yet with a real AI agent.

## Settings

They are in `wrangler.jsonc`, under `vars`. Deploy again after a change.

| Name | Meaning |
|---|---|
| `TRAP` | `on` turns on `BLOCKING`, `OFFICE` and `GAPS` together, whatever they say |
| `BLOCKING` | `on` blocks proven attackers. `off` only writes what would be blocked |
| `BLOCK_MINUTES` | Length of a block, from 1 to 1440 minutes |
| `IGNORE` | Addresses and ranges that are never checked, separated with spaces |
| `DECOYS` | More decoys: `/dump.sql`, `/openapi.json`, `/docker-compose.yml` and [others from the list](../internal/decoy/catalog.go) |
| `DISABLED_DECOYS` | Decoys to turn off, when your app really uses that path |
| `PANEL_PATH` | Path of the fake panel. When empty, every installation draws its own |
| `OFFICE` | `on` lets planted passwords open [a false back office](#a-false-back-office) |
| `GAPS` | `on` shows programs [a decoy at names such as `/admin`](#decoys-where-your-site-has-nothing) when your app says 404 |
| `ALERT_LEVEL` | `low`, `medium` or `high` |
| `LANGUAGE` | Language of the alerts, `en` or `pl` |

Run it for a few days with `BLOCKING` off. Look in the logs for `would_block`. If only attackers are there, turn it on.

**Somebody was blocked by mistake?** Add their address to `IGNORE` and deploy. The block ends at once.

## What it costs

Every request to your site is one more request to a Worker. The free plan has 100,000 of them a day, [shared by all Workers of your account](https://developers.cloudflare.com/workers/platform/limits/). When your app is a Worker, Cloudflare [takes no extra fee](https://developers.cloudflare.com/workers/platform/pricing/) for a call to it through `services`, but does not say clearly whether the call counts towards the free daily limit.

Only suspicious requests use the memory (Durable Objects), and with `BLOCKING` on also one small question a minute from each data centre that has visitors.

**What happens when the free limit ends?** Cloudflare then shows an error instead of your site. When your app is on a server, you can choose in the settings of the route that visitors go straight to it (Fail open). Think about the paid plan before you have that much traffic.

## Good to know

* Ordinary requests are not changed. When SableWarden itself fails, visitors go to your app as usual.
* The first 64 KB of a form are read, after your app already has it. So a single attack in a form reaches your app, and the block starts with the next request.
* A block works at once where the attack came in. Other data centres of Cloudflare learn about it within about two minutes, or at the next attack.
* Pictures and styles are not checked, to save the limit.
* The same rules protect innocent people as on a server: a link or a hostile page cannot get a visitor blocked, and search engines, private addresses and Cloudflare are never blocked. To confirm a search engine, the Worker asks Cloudflare's DNS about the address before a block.
* Memory about a visitor ends about an hour after their last suspicious step, or with the block. The list of the last blocks and alerts stays until new ones replace it. With `FINDINGS_KEY` set, findings are kept too. The page does not show them after 7 days, and they are deleted with the next finding.
* Cloudflare's own firewall stands before every Worker. It refused some of our attacks by itself, for example a request from sqlmap and one for `/wp-config.php.bak`. SableWarden does not see those.

## What we measured

On 28 December 2026 we put it in front of one real site, a Worker with a custom domain on the free plan. One site and a few minutes are an example, not a proof.

| Test | Result |
|---|---|
| The site before and after | The home page had the same size and headers. Scripts, the logo and `robots.txt` loaded |
| Five decoy files | Four answered, one was refused by Cloudflare first |
| A planted password used from another address | Noticed, with the address that took it |
| Blocking on: the address that used it | Refused within about a second |
| Blocking on: the address that took it, in another data centre | Refused after 33 seconds |
| Two different SQL injections from one program | Blocked |
| A visitor with the headers of a browser, at the same time | Never refused |
| After the block ended | Everybody was let in again |
| Alerts to Discord | Three attacks gave three messages, and a repeated one gave no second message |

A day later the same site got the [false back office](#a-false-back-office), with blocking on:

| Test | Result |
|---|---|
| Sign in to the fake panel with a password from `/.env` | Let in, and the real site was closed at once |
| A script that followed the links | 105 pages in 9 seconds, no dead end, about 49 thousand tokens by our guess of four bytes for a token |
| Time for one page | 0.07 seconds for half of them, 0.12 seconds for 95 of 100 |
| The key from the settings, used from another address | Let in and noticed, with the address that took it |
| An ordinary visitor at the same time | Never refused |
| Work for one request, for the last 100 requests | At most 4 ms for 95 of 100, the longest 16 ms, and none was stopped by the limit of the free plan |

On 29 December it got the [decoys at names like `/admin`](reference.md#decoys-where-your-site-has-nothing) too, for a few minutes with blocking on. A script played the attacker:

| Who | What happened |
|---|---|
| A program asked for `/admin` | It got a form with a planted password |
| It signed in with that password | It got into the false back office |
| It went back to the real site | Refused after 0.6 seconds, while the false back office stayed open |
| A visitor with the headers of a browser | Never refused, and saw the site's own "not found" at `/admin` |
| A robot that says so, and a program with a key | Also the site's own "not found" |

Not measured: a long run, much traffic, the cost and an app on an ordinary server.
