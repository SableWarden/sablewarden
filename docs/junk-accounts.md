# Junk accounts

[Polska wersja](pl/junk-accounts.md) | [All guides](README.md)

Anyone can get a mailbox for ten minutes and create hundreds of accounts with it. Here is a ready list of **more than 12,000 domains** of such services and three ways to use it. All are free, and no address leaves your server.

## With SableWarden

Add this to the configuration file, or set `SABLEWARDEN_JUNK_MAIL=refuse`:

```json
"junk_mail": { "mode": "refuse", "paths": [], "allow": [], "file": "" }
```

| Setting | What it does |
|---|---|
| `mode` | `off` is the default. `refuse` answers with status 422 and a short explanation. `mark` lets the form through and adds the header `X-SableWarden-Junk-Mail` with the domain, so your application decides. |
| `paths` | The exact addresses that your forms are sent to. When empty, names such as `/register`, `/sign-up` or `/api/users` are recognised. |
| `allow` | Domains that are fine for you |
| `file` | A file with more domains, one in each line |

Test your form afterwards. Your page may show its own message when it gets status 422.

## In your own code

Download [the list](https://raw.githubusercontent.com/SableWarden/sablewarden/main/internal/junkmail/domains.txt) as `domains.txt` and check on the server, not only in the browser.

**JavaScript, Node.js**

```js
import { readFileSync } from "node:fs";
const junk = new Set(readFileSync("domains.txt", "utf8").trim().split("\n"));

export function isJunkMail(address) {
  const parts = address.trim().toLowerCase().replace(/\.+$/, "").split("@").pop().split(".");
  return parts.some((_, i) => junk.has(parts.slice(i).join(".")));
}
```

**Python**

```python
junk = set(open("domains.txt", encoding="utf-8").read().split())

def is_junk_mail(address):
    parts = address.strip().lower().rstrip(".").split("@")[-1].split(".")
    return any(".".join(parts[i:]) in junk for i in range(len(parts)))
```

**PHP**

```php
function is_junk_mail(string $address): bool {
    static $junk;
    $junk ??= array_flip(file(__DIR__ . '/domains.txt', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES));
    $at = strrpos($address, '@');
    $domain = rtrim(strtolower(trim(substr($address, $at === false ? 0 : $at + 1))), '.');
    for (; $domain !== ''; $domain = substr(strstr($domain, '.') ?: '.', 1)) {
        if (isset($junk[$domain])) return true;
    }
    return false;
}
```

## Accounts that you already have

Save the addresses to a file, one in each line. The check runs on your computer.

```bash
sablewarden mail < addresses.txt
```

Do not delete accounts because of this alone. Look at what they do first.

## What the list cannot do

* New services appear every day, and anyone can buy a domain. The list stops the lazy ones.
* Some people use such a mailbox to protect their privacy. Tell them why you refuse it.
* We test that Gmail, Outlook, Proton, iCloud, large Polish providers and services that hide an address, such as Apple's, are not on the list. If a good domain is refused, add it to `allow` and [tell the authors](https://github.com/disposable-email-domains/disposable-email-domains/issues).

So do these too:

1. **Confirm the address** before the account can do anything that costs you money.
2. **Limit new accounts** per address and per day.
3. **Add a check for programs**, for example [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/), and verify its answer on the server.
4. **Give free credits late**, after the first real use.

## Where the list comes from

[disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains), in the public domain (CC0 1.0). PyPI, the largest collection of Python packages, uses it too. Our copy is from 26 December 2026. `scripts/update-junkmail.sh` brings a newer one.
