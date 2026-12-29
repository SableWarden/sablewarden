# A false back office for thieves

[All guides](README.md)

SableWarden plants false passwords. With `-office` they work: whoever signs in to the decoy panel with one gets into a back office with customers, orders, tickets, exports and an internal API. All of it is invented.

```bash
sablewarden run -upstream http://127.0.0.1:3000 -office
```

It also works [beside nginx](beside.md), and as `SABLEWARDEN_OFFICE=true` or `"office": true`. It is off by default. The version for [Cloudflare Workers](cloudflare-workers.md#a-false-back-office) has it too, with limits of its own.

## What it is good for

* **It costs the attacker.** An AI agent pays for every page that it reads, and usually sends what it has read again with every further step. For you a page is about a millisecond of work and a few kilobytes.
* **It keeps them away from the site.** With `blocking.enabled` the real site is closed for the thief, and the office stays open.
* **You see it.** An alert says when somebody enters, and again after 10, 100, 1000 and 10000 pages, with a careful guess of the tokens.

## Who gets in

Only somebody with a planted password or key. Visitors, search engines and scanners see the form for signing in, and no page of your site links to it.

## What is inside

* People are a first name and one letter, mailboxes are hidden, card numbers are missing. The password hashes are random, so no password belongs to them and cracking them never ends.
* Every page leads to other pages of the office. New exports take a few minutes, like real ones. A quote in a parameter gives a database error that leads nowhere.
* The settings hold more planted credentials. When they are used on your site, you hear about it.
* It gives no orders to the AI that reads it, runs nothing, answers without tricks such as endless files, and stores nothing that is sent to it. [Why we do not attack back](agents.md#attacking-back)

One visitor gets at most 100 MB a day and all together 1 GB. Then the form refuses them.

## Think about this first

* **Somebody may publish the invented data as a leak of your customers.** Then you have to explain it. The findings show that the data came from the office, and none of the numbers exist in your database.
* An attacker who stays longer also looks at you longer. If you prefer that they leave, use blocks alone.
* A person will notice sooner or later that nothing there is real. An agent may notice too.

## Other tools for this

| Tool | What it does |
|---|---|
| [Cloudflare AI Labyrinth](https://developers.cloudflare.com/bots/additional-configurations/ai-labyrinth/) | Hidden links into a maze of generated pages, for crawlers that copy content. A switch in the panel. It does not block. You can use both |
| [AgentTarpit](https://github.com/Tenrion618/agent-tarpit) | An endless chain of decoys for attack agents, as a separate server |
| [AI Tarpit](https://github.com/rbidou/aitarpit) | A false intranet with many techniques. Some of them speak to the agent |

Attack agents learn to leave such places. A [change proposed for ARTEX](https://github.com/BaaRai/ARTEX/pull/1235) gives up on a part of a site where many addresses return pages of the same shape, lie very deep or answer very slowly. The office is built like an ordinary old panel instead of a maze: a few short addresses with parameters, pages that differ, and no artificial delays. **We did not test whether that is enough**, neither with that change nor with a real agent.

## What we measured

A script that read about 100 pages took in about 185 thousand tokens by our guess of four bytes for a token. That says how much there is to read. It does not say how long a real agent stays.
