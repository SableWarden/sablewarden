# Your site

[Polska wersja](pl/website.md) | [All guides](README.md)

How a site or an app usually gets broken into, and what to do about it. The last column says where SableWarden helps.

| Attack, in plain words | What you do | SableWarden |
|---|---|---|
| **Someone opens another person's data** by changing a number in the address | On the server, check in every request that the record belongs to the signed in user. This is one of the most common serious mistakes. | Cannot see it. Only your code knows who owns what. |
| **Someone guesses passwords** | Limit attempts per account and per address, offer two step login, and require it for admins. | Reports 20 refused logins in an hour. [Which answers of your app it recognises](logins.md) |
| **Someone finds a forgotten file** such as `.env`, a backup or `.git` | Publish only the build folder. Keep secrets outside it. | The Scout finds your real files. Decoys show who is looking. |
| **Text from a form becomes a command** (SQL injection, command injection) | Use the parameters of your database library, never join text into a query. Never pass user input to a shell. | Reports common attempts. With `-block` it stops a program after two of them, but the mistake stays until you repair it. |
| **Text from a user runs in another browser** (XSS) | Let the framework escape text. Avoid `dangerouslySetInnerHTML` and `v-html`. Add a Content Security Policy. | The Scout checks the policy. Attempts in addresses are reported. |
| **Your server is asked to fetch an internal address** (SSRF) | If users can give a URL, allow only known hosts and block private addresses, also after a redirect. | Reports common attempts. |
| **An uploaded file runs as a program** | Store uploads outside the site folder or in object storage, rename them, and check type and size. | Cannot see it. |
| **A login token is forged** | Use a known library, name the allowed algorithm yourself and check expiry. Reject `alg: none`. | Reports tokens without a signature. |
| **A fake payment message arrives** | Verify the signature of every webhook, for example from Stripe. | Cannot see it. |
| **Someone floods the site or runs up your bill** | Use a CDN with protection against floods. Limit expensive actions per user. | With `-block`, one address gets 30 requests a second. It cannot stop a flood from many addresses. |

## Where the app runs

* **HTTPS everywhere.** Caddy and most hosting providers do this for you.
* **Only ports 80 and 443 are open.** Reach the server over SSH with keys, not passwords.
* **The app cannot be reached around SableWarden or the CDN.** Otherwise attackers use the side door.
* **The app may contact only what it needs.** Microsoft gives the same advice: "Restrict outbound connections from web servers. Allow only the destinations each server needs".
* **The app does not run as root** and has its own database user with few rights.
* **Test versions are behind a login.** They often hold real data and old code.

## Questions to ask before a launch

1. What does a signed out visitor see at each API address?
2. What does user B see when they open the addresses of user A?
3. What happens after 100 wrong passwords?
4. What do error pages say? They should not show code, paths or versions.
5. If the server disappeared today, how long until you are back?

To go deeper, read the [OWASP Top 10](https://owasp.org/www-project-top-ten/) and the [OWASP Cheat Sheets](https://cheatsheetseries.owasp.org/).
