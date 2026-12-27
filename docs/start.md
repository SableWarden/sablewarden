# Ten steps for today

[Polska wersja](pl/start.md) | [All guides](README.md)

In order of importance. Stop whenever you like: each step helps on its own.

- [ ] **1. Turn on two step login** for your email, GitHub, hosting, domain and payments. Start with email, because it can reset all the others. Use an app or a passkey, not SMS, where you can.
- [ ] **2. Use a password manager** and a different password everywhere.
- [ ] **3. Look for secrets in your code.** Search the project, and its Git history, for `key`, `secret`, `password` and `token`. Replace every secret you find at the service that issued it. Deleting the line is not enough, because Git remembers.
- [ ] **4. Look for secrets in the browser.** Everything in your frontend is public, including variables that start with `NEXT_PUBLIC_` or `VITE_`. Secret keys belong on the server.
- [ ] **5. Check who can read your database.** With Supabase or Firebase, turn on the access rules for every table. Then sign in as a second test user and try to open the data of the first.
- [ ] **6. Close what should not be open.** The database, admin panels and test versions should not be reachable from the internet.
- [ ] **7. Update.** Install updates for your framework, plugins and server, and turn on automatic security updates.
- [ ] **8. Limit login attempts** and expensive actions such as sending emails or calling an AI model.
- [ ] **9. Make a backup and restore it once.** A backup that nobody has restored is only a hope. Keep one copy where the server cannot delete it.
- [ ] **10. Set spending limits** at your cloud and AI providers, with an alert by email.

## Let SableWarden check it

The Scout looks at your site from the outside and tells you what to repair, including secret keys in your JavaScript. It only reads, and only after the site proves that it is yours.

```bash
./bin/sablewarden scout -site https://example.com
```

Then let SableWarden [stand in front of the site](../README.md#protect-a-site). It tells you when someone looks for your secrets.

## Next

* [Your site](website.md)
* [Your project](project.md)
* [When you are attacked](incident.md): read it before you need it
