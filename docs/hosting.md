# Vercel, Netlify and other hosting

[Polska wersja](pl/hosting.md) | [All guides](README.md)

SableWarden is a program that stands in front of your app. Vercel and Netlify have no place for it, so there we give you rules for their own protection. Where your app runs in a container, SableWarden itself can run.

| Your hosting | What to use |
|---|---|
| Vercel | [Three rules for its firewall](#vercel) |
| Netlify | [Two small files](#netlify) |
| Render, Railway, Fly.io or another place for containers | [SableWarden in front of your app](#render-railway-flyio-and-other-containers) |
| Cloudflare Workers | [SableWarden for Workers](cloudflare-workers.md) |
| Your domain is at Cloudflare | [Cloudflare](cloudflare.md) |

> We checked the Vercel rules with its own command line program and a simulated account, and the Netlify files with its own route builder. Neither has run on a real account yet. Look at the result after you add them.

## Vercel

You need the [Vercel CLI](https://vercel.com/docs/cli). Run this in the folder of your project:

```bash
vercel link
```

```bash
curl -fsSLO https://raw.githubusercontent.com/SableWarden/sablewarden/main/hosting/vercel.sh
```

Read the file, then prepare the rules. Nothing is live yet:

```bash
sh vercel.sh
```

Look at them, and switch them on:

```bash
vercel firewall diff
```

```bash
vercel firewall publish
```

`vercel firewall discard` throws away all changes that you have not published, also your own.

| Rule | What happens |
|---|---|
| **SableWarden tools.** The program names itself sqlmap, Nikto, nuclei or another known tool. | A check that programs rarely pass and people do |
| **SableWarden paths.** Somebody asks for `/.env`, `/.git/`, `/wp-admin` and similar. | The same check |
| **SableWarden flood.** More than 600 requests in a minute from one address. | Refused until the minute is over |

* **The free Hobby plan** allows three custom rules, one of them a limit. These are exactly three, so there is no room beside your own.
* **WordPress behind Vercel?** Remove the second rule before you publish: `vercel firewall rules remove "SableWarden paths"`.
* **Many people behind one address,** for example a school? Raise 600 in the file first.
* **Cost.** Vercel charges for requests counted by a limit above the amount in your plan. Check its [prices](https://vercel.com/docs/vercel-firewall/vercel-waf/usage-and-pricing).
* **Text of an attack is not covered.** Vercel's command asks for the name of one parameter, and an attack can use any of them.

When many addresses attack at once, this checks every visitor for an hour. It works immediately and may stop mobile apps and other programs that use your API:

```bash
vercel firewall attack-mode enable --duration 1h
```

```bash
vercel firewall attack-mode disable
```

To remove our rules, run `vercel firewall rules remove` with each of the three names, then publish.

## Netlify

Run this in the folder of your project:

```bash
mkdir -p netlify/edge-functions && cd netlify/edge-functions
```

```bash
curl -fsSLO https://raw.githubusercontent.com/SableWarden/sablewarden/main/hosting/netlify/sablewarden-tools.js
```

```bash
curl -fsSLO https://raw.githubusercontent.com/SableWarden/sablewarden/main/hosting/netlify/sablewarden-requests.js
```

Read both files, commit them and deploy as usual. To remove the protection, delete them.

| File | What it does | When it runs |
|---|---|---|
| `sablewarden-tools.js` | Refuses programs that name themselves as an attack tool | Only for such programs |
| `sablewarden-requests.js` | Refuses SQL injection, `../../`, `<script` and similar text in the address. Stops an address after 600 requests in a minute | For every page and API call, not for pictures, styles and scripts |

* **Netlify has no check for people here,** so these visitors get a plain refusal. If your site has a search in which people type code, remove the matching words from `texts`.
* **Use.** The second file runs often, and that counts towards your plan. Watch the usage in the first days. If it is too much, change `path` to `/api/*`.
* **Limits.** The free plan allows two such limits in the code of a project. This uses one.
* **If a file fails,** the visitor is let through and your site keeps working.

Test it after the deploy. The first command must show 403, the second 200:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -A sqlmap https://example.com/
```

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://example.com/
```

## Render, Railway, Fly.io and other containers

Here SableWarden can run as the public service, with your app private behind it.

1. Run your app as a **private service**, without a public address.
2. Run SableWarden from the [Dockerfile](../Dockerfile) as the **public service** on port 8080, and set `SABLEWARDEN_UPSTREAM` to the private address of your app.
3. Give it a permanent disk at `/data`. Otherwise the log and the key disappear with every deploy.
4. **Do not make port 9090 public.** That is the panel.
5. **Leave blocking off** and check the addresses. Open your site at `/.env` from a phone without Wi-Fi and look at the incident. It must show the address of the phone.

If it shows an address of the hosting, SableWarden does not know its proxy. Add that proxy to `SABLEWARDEN_TRUSTED_PROXIES`, using the ranges from the documentation of your hosting, and check again. **Turn on blocking only when the phone's address is right.** Otherwise one block could close the site for everyone.

We have not run SableWarden on these three yet. If you do, [tell us](https://github.com/SableWarden/sablewarden/issues) what worked.

## Limits

* Rules at Vercel and Netlify catch the obvious attempts. They have no decoys, no panel and no memory of a visitor, so an agent that hides its name and works slowly gets through.
* What they stop appears at your hosting, not in SableWarden.
* They do not repair a hole in your app. Start with [Your site](website.md).
