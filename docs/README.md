# Security for founders

[About SableWarden](../README.md)

You built something and put it online. This is the short way to protect it, written for people who are not security experts. Everything here is free and works without SableWarden too.

## Where to start

| You want to | Read | Time |
|---|---|---|
| Do the most important things today | [Ten steps for today](start.md) | about an hour of work |
| Protect a site or an app | [Your site](website.md) | 10 minutes |
| Protect code, keys, accounts and AI tools | [Your project](project.md) | 10 minutes |
| Let your AI assistant check and repair your app | [Skills for coding assistants](https://github.com/SableWarden/skills) | 5 minutes |
| Stop part of an attack at Cloudflare | [Cloudflare](cloudflare.md) | 5 minutes |
| Keep nginx in front and put SableWarden beside it | [Beside your site](beside.md) | 15 minutes |
| Look up a setting or a signal | [Reference](reference.md) | when needed |
| Compare SableWarden with other projects | [Other projects](compare.md) | 3 minutes |
| Make an attack expensive for an AI agent | [A false back office](office.md) | 5 minutes |
| Protect an app on Cloudflare Workers | [SableWarden on Workers](cloudflare-workers.md) | 15 minutes |
| Protect an app on Vercel, Netlify or another hosting | [Other hosting](hosting.md) | 5 minutes |
| Check your code, keys, packages and server | [Recommended tools](tools.md) | 5 minutes |
| Stop accounts made with throwaway email | [Junk accounts](junk-accounts.md) | 5 minutes |
| Know what to do when something happens | [When you are attacked](incident.md) | 5 minutes |
| Understand AI attack agents | [ARTEX: what it does and how we defend](artex.md) | 15 minutes |
| Know the other AI attack agents | [Ten more agents and our defence](agents.md) | 10 minutes |
| Send a report or connect other tools | [Reports and integrations](integrations.md) | 5 minutes |
| Decide whether to trust SableWarden | [Threat model](threat-model.md) and [what we measured](benchmark.md) | 10 minutes |
| See what real AI agents did | [All runs, good and bad](agent-runs.md) | 5 minutes |
| Test SableWarden with a real AI agent | [The laboratory](agent-lab.md) | 10 minutes |
| See where the project is going | [Direction](direction.md) | 5 minutes |
| Check where our facts come from | [Sources](sources.md) | |

## Why now

AI agents do not know new tricks. They try the old ones without getting tired. Microsoft writes about ARTEX, the best known of them:

> ARTEX does not introduce new attack techniques; it uses common, pre-existing penetration testing tools and techniques.

[Microsoft, 25 November 2026](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)

That is good news. The basics still work, and most of them cost nothing. What changed is that "nobody will find my small project" is no longer a plan.

## Pass it on

Send a friend who has just launched something this text:

> Before you get your first users, spend an hour on this: ten steps that stop the most common attacks, in plain language and free. https://github.com/SableWarden/sablewarden/blob/main/docs/start.md

For the README of a project that uses SableWarden:

```markdown
Watched by [SableWarden](https://github.com/SableWarden/sablewarden), open source protection against AI attack agents.
```

**Do not put this on the protected site itself.** Decoys work best when a visitor does not expect them.

Found a mistake, or is something hard to understand? Open an issue. A question from a beginner is as useful as a correction from an expert.
