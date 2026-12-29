# SableWarden beside your site

[All guides](README.md)

nginx keeps serving your site. SableWarden stands beside it and gets only three things: the decoys, a short question before each request, and copies of forms. **When SableWarden stops, your site goes on without it.**

| | In front (`run -upstream`) | Beside (`run -beside`) |
|---|---|---|
| Who carries the traffic | SableWarden | nginx |
| SableWarden stops | The site stops | The site works, without protection |
| Changes at your application | New address | None |
| Slowing down, `robots.txt` trail, decoys in gaps, junk email check | Yes | No, they change the traffic |

You need nginx 1.13.4 or newer with `auth_request`, on the same machine. Check with `nginx -V 2>&1 | grep -o http_auth_request`. The packages of Debian and Ubuntu have it.

## Set it up

1. Start SableWarden. It listens only on this machine. `-upstream` is optional and lets decoys look like your pages:

   ```bash
   sablewarden run -beside -upstream http://127.0.0.1:3000 -data /var/lib/sablewarden
   ```

2. Let it write the settings for nginx. Every installation gets its own, so do not copy them from somebody else:

   ```bash
   sablewarden nginx http -data /var/lib/sablewarden | sudo tee /etc/nginx/conf.d/sablewarden.conf
   ```

   ```bash
   sablewarden nginx site -data /var/lib/sablewarden | sudo tee /etc/nginx/snippets/sablewarden.conf
   ```

3. Add this as the **first line** of the `server` block of your site:

   ```nginx
   include /etc/nginx/snippets/sablewarden.conf;
   ```

4. Test and load it:

   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```

Open `/.env` on your site. You get a decoy, and `sablewarden report` shows your visit. Write the settings again when you add a decoy in the panel.

To go back, delete the `include` line and reload nginx.

**nginx in another container?** Add its address to `trusted_proxies`. Only programs from this list can speak for your visitors. Everybody else is ignored, with a warning in the log, and your site goes on.

**Only watching.** Without `blocking.enabled` nobody is refused. If you never want blocks, add `-watch` to both `sablewarden nginx` commands: nginx then sends copies and asks nothing.

**Behind Cloudflare** or another proxy, nginx has to know the real address of the visitor first, with [`set_real_ip_from`](https://nginx.org/en/docs/http/ngx_http_realip_module.html). Otherwise all visitors look the same.

## Send attackers into a false copy

A block tells an attacker to change the address. A false copy does not. Start a second copy of your application with invented data:

```bash
sablewarden run -beside -upstream http://127.0.0.1:3000 -shadow http://127.0.0.1:3001
```

Whoever is proven to attack talks to the copy from that moment on. The addresses and pages are the same, so an exploit that works hits data that is worth nothing. This also works with SableWarden in front.

Proof means a planted credential, a series of attacks that only a program sends, or the name of an attack tool. A flood or a block set by hand still gets the page for blocked visitors.

**The copy will be broken into. Build it for that:**

- [ ] Its own container or machine, its own database, no shared folder
- [ ] No way out to the internet or to your internal network
- [ ] Only invented data and new keys. No key, session secret or password from the real site
- [ ] Nobody reads its data as real. People who share the address of an attacker can land there too, and their session cookie reaches the copy
- [ ] Limits for memory, processor and disk. Build it again after an attack

If you cannot do that, do not use `-shadow`. Blocking is safer than a badly separated copy.

The idea comes from research. In [A Gingerbread House for LLM Agents](https://arxiv.org/abs/2611.07611) (Roh and others, 2026) ARTEX broke into 20 of 40 test applications without a defence and into none with decoys and a false copy (31 valid runs). For another agent it fell from 26 to 5 of 40. In about half of the runs with decoys, ARTEX's exploit worked, but only on the copy. **Those are not measurements of SableWarden.** Their decoys were planned from the source code of each application, and their rules differ. The authors also did not compare it with simple blocking.

## What it does not do

* **The first attack reaches your application.** Forms are judged from a copy, so the request that proves an attack in its body has already arrived. In addresses and headers it is noticed before. Repair holes first.
* **An attacker with a new address starts from zero** and gets the real site until the next proof.
* A wrong password that your application answers with status 200 and the form again is not counted. Statuses 401, 400, 403, 422, 429 and redirects back to the form are.
* A `location` with its own `auth_request`, `mirror` or `error_page` does not inherit the settings above. With its own `error_page` a blocked visitor gets a plain 403 and never the copy.
* A `server` block with its own `access_log` needs the line from the http part too. SableWarden warns when it gets no statuses.
* nginx reads a whole body before it passes the request on, so streaming uploads are not streamed any more.
* If SableWarden hangs instead of stopping, each request waits up to 0.3 seconds for it, and up to 0.6 seconds around forms.

## What we measured

On one small machine with nginx 1.24 and 200 requests in a row: 0.8 ms for the application alone, 1.4 ms with nginx and the question to SableWarden. It was tested with nginx and simulated visitors, not yet on a busy site and not with a real agent. [Tell us](https://github.com/SableWarden/sablewarden/issues) how it goes.
