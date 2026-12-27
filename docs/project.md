# Your project

[Polska wersja](pl/project.md) | [All guides](README.md)

Attackers do not need to break into your site if they find the keys to it. SableWarden watches the site, so the things on this page are up to you.

## Keys and secrets

* Keep them in the settings of your hosting or in a secret manager. Never in code, chat, screenshots or the frontend.
* One key for each purpose, with the fewest rights that work. A key that only sends email cannot delete a database.
* Separate keys for testing and production.
* Know how to replace each one. Write a short list: which key, where it is used, where to change it.
* **A secret that leaked once stays leaked.** Replace it. Microsoft says it plainly: "invalidate and replace any secret found in code or configuration files, including .env files."

## GitHub

* Two step login for everyone in the organisation.
* Turn on secret scanning with push protection and Dependabot, where your plan has them.
* Protect the main branch: changes only through a pull request with passing checks.
* Give workflows read rights by default (`permissions: contents: read`) and pin foreign actions to a commit.
* Be careful with `pull_request_target`: it can give your secrets to a stranger's code.
* Remove people and apps that no longer need access.

## Packages

* Commit the lockfile and install from it (`npm ci`).
* Before you add a package, look at its exact name, age and authors. AI assistants sometimes invent names, and attackers register them.
* Fewer packages mean fewer surprises.

## AI coding tools

* An assistant with a terminal can do what you can do. Give it a project without production keys.
* Files such as `.mcp.json`, `.cursor/mcp.json` and `.claude/settings.local.json` can hold tokens. Put them in `.gitignore` when they do, and never publish them. Attackers already look for them on websites.
* Text from issues, web pages and emails can contain orders for your assistant. Read a command before you approve it.
* Review generated code where money, logins or personal data are involved. Ask the assistant to list who can read each record, then test it yourself.

## If your product uses AI

* The key stays on your server, with a daily limit per user and a spending limit at the provider.
* Treat the answer of a model like text from a stranger: check it before you show it, save it or run it.
* The model must not decide about rights. Your code does.
* Do not put anything into a prompt that a user must not see.

## Accounts and domain

* The domain is the key to your email and your login pages. Turn on the registrar lock and automatic renewal.
* Set SPF, DKIM and DMARC, so that others cannot easily send email in your name.
* At least two people can reach the important accounts. Keep recovery codes offline.
* When someone leaves, close their access the same day.

## People

Many break-ins start with a message, not with code. Agree on one rule: **nobody changes a payment, a password or access because of a message alone.** Check with the person in another way.
