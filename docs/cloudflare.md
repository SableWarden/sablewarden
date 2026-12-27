# Cloudflare

[Polska wersja](pl/cloudflare.md) | [All guides](README.md)

If your domain is at Cloudflare, part of an attack can end there, before it costs your server anything. SableWarden adds the rules for you. They fit the free plan.

> We checked this against the published description of Cloudflare's API, its open source rule engine and a simulated account. It has not run on a real account yet. Look at the rules in the Cloudflare dashboard after you add them.

## With a button

1. Open the panel, choose **Cloudflare** and press **Create a token at Cloudflare**.
2. Check that the form shows three permissions, and add the missing ones: **Zone, Read**; **Zone WAF, Edit**; **Zone Settings, Edit**. Under Zone Resources choose only your domain.
3. Set the token on your server and restart SableWarden:

```bash
export SABLEWARDEN_CLOUDFLARE_TOKEN=your-token
export SABLEWARDEN_SITE=https://example.com
export SABLEWARDEN_TRUSTED_PROXIES=cloudflare
```

4. In the panel, read the rules and press **Add to Cloudflare**.

The token stays on your server, is sent only to Cloudflare and never appears in the panel or the logs. You can also keep it in a file: `SABLEWARDEN_CLOUDFLARE_TOKEN_FILE`.

## What is added

| Rule | What happens |
|---|---|
| **Attack tools.** The program names itself sqlmap, Nikto, nuclei or another known tool. | A check that programs rarely pass and people do |
| **Text of an attack.** The parameters of an address contain SQL injection, `../../`, `<script` or similar text. | The same check |
| **Flood from one address.** 600 requests in 10 seconds, or 20 times your `blocking.rate`. | Stopped for 10 seconds, again and again while it goes on |

This uses two of the five custom rules and the only rate limit of the free plan. If your own rules already use them, Cloudflare refuses ours and the panel shows why.

* Only rules with our own reference are changed or removed. Yours stay as they are.
* A rule that you turn off at Cloudflare stays off.
* **Remove from Cloudflare** takes all of ours out.
* Every change goes to `audit.jsonl`.

## When many addresses attack at once

Press **Turn on now** under Heavy attack. Cloudflare then checks every visitor in the browser first (its name there is Under Attack mode). SableWarden alone cannot stop such a flood.

It also stops mobile apps, webhooks such as payment messages, and search engines may have trouble too. Turn it off afterwards. Your earlier security level comes back.

## Without the panel

```bash
sablewarden cloudflare show
```

`add`, `remove`, `attack-on` and `attack-off` do the same as the buttons. To add the rules by hand, print them and paste them under Security, Security rules. This needs no token:

```bash
sablewarden cloudflare rules
```

## Three things that people forget

1. **The orange cloud.** In the DNS settings your site must be Proxied. Otherwise visitors go past Cloudflare and the rules do nothing. The panel warns you.
2. **`trusted_proxies` with the word `cloudflare`.** Otherwise SableWarden sees only Cloudflare's addresses and can block nobody. Do not add it when visitors do not come through Cloudflare. With Caddy or nginx in between, [see below](#with-caddy-or-nginx-on-your-server).
3. **The side door.** Whoever knows the address of your server can go around Cloudflare. Let your firewall accept ports 80 and 443 only from [Cloudflare's addresses](https://www.cloudflare.com/ips/), or use [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/). The addresses alone do not prove that a request came through your account, so [Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/) with your own certificate is stronger.

## With Caddy or nginx on your server

Visitors then come through Cloudflare, your web server and SableWarden. Two settings keep their real address.

**1. SableWarden** must also trust the web server next to it:

```bash
export SABLEWARDEN_TRUSTED_PROXIES=127.0.0.1,cloudflare
```

**2. Caddy** throws away the address of the visitor unless it trusts Cloudflare. Without this SableWarden sees only Cloudflare's addresses and can block nobody. Save Cloudflare's list first:

```bash
v4=$(curl -fsS https://www.cloudflare.com/ips-v4) && v6=$(curl -fsS https://www.cloudflare.com/ips-v6) &&
echo trusted_proxies static $v4 $v6 | sudo tee /etc/caddy/cloudflare-proxies
```

Then put the first block at the very top of `/etc/caddy/Caddyfile`. If you already have such a block, add only `servers` to it:

```
{
	servers {
		import /etc/caddy/cloudflare-proxies
		trusted_proxies_strict
	}
}

example.com {
	reverse_proxy 127.0.0.1:8080
}
```

Run `sudo caddy validate --config /etc/caddy/Caddyfile` before you reload Caddy. Save the list again from time to time, because Cloudflare can change it.

**nginx** needs no list, only these lines inside `location /`:

```nginx
proxy_pass http://127.0.0.1:8080;
proxy_set_header Host $host;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
```

**Check it.** Open your site from a phone without Wi-Fi, at the address `/.env`. The panel must show the address of the phone, not one of Cloudflare's.

## Limits

* An attack that Cloudflare stops does not appear in the SableWarden panel. Look under Security at Cloudflare.
* The free plan allows no regular expressions, so the rules catch the obvious attempts. SableWarden still checks everything that comes through.
* When your page itself loads data with such text in the address, for example a search for `<script`, the check can break that one request.
