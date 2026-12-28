# SableWarden on Cloudflare Workers

[Polska wersja](pl/cloudflare-workers.md) | [All guides](README.md)

Does your app run on Cloudflare Workers, or do you have no Linux server for SableWarden? This is a small version that runs at Cloudflare itself. It stands in front of your app, shows decoys to attackers, recognises them and can block them. The free plan is enough to start.

> This version is new. We tested it on our computers in the same engine that Cloudflare uses, and compared its decisions with the main program. It has not run on a real account yet. Start with blocking off and look at the logs.

## What it does

| | On a server | On Workers |
|---|---|---|
| Decoys and planted passwords | yes | yes |
| Attack tools, SQL injection and other attacks | yes | yes |
| Blocking of proven attackers | yes | yes |
| Alerts to Discord, Telegram or a webhook | yes | yes |
| Panel and reports | yes | not yet, findings are in the logs |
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

If the domain already leads to your Worker, Cloudflare may refuse the same route. Remove the route or custom domain from your app first. When your app used a custom domain, give one to SableWarden instead: `"routes": [{ "pattern": "example.com", "custom_domain": true }]`.

5. **Check it.** Open your site. It must work as before. Then open `/.env` on your domain. You should see a settings file with fake passwords. The finding is in the dashboard, in the logs of the Worker `sablewarden`.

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

## Settings

They are in `wrangler.jsonc`, under `vars`. Deploy again after a change.

| Name | Meaning |
|---|---|
| `BLOCKING` | `on` blocks proven attackers. `off` only writes what would be blocked |
| `BLOCK_MINUTES` | Length of a block, from 1 to 1440 minutes |
| `IGNORE` | Addresses and ranges that are never checked, separated with spaces |
| `DECOYS` | More decoys: `/dump.sql`, `/openapi.json`, `/docker-compose.yml` and [others from the list](../internal/decoy/catalog.go) |
| `DISABLED_DECOYS` | Decoys to turn off, when your app really uses that path |
| `PANEL_PATH` | Path of the fake panel. When empty, every installation draws its own |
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
* Memory about a visitor ends about an hour after their last suspicious step, or with the block. The list of the last blocks and alerts stays until new ones replace it.
