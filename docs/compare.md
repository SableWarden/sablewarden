# Other projects against AI attack agents

[All guides](README.md)

What others do, in short, from their own descriptions in December 2026. **We did not run these tools**, so this is no test and no ranking. Something wrong? Tell us in an [issue](https://github.com/SableWarden/sablewarden/issues).

| Project | What it says it does | Look at it when |
|---|---|---|
| [Cloudflare AI Labyrinth](https://developers.cloudflare.com/bots/additional-configurations/ai-labyrinth/) | Hidden links into a maze of generated pages, for crawlers that copy content | Your site is at Cloudflare and copying is your problem |
| [mir4ge-nginx](https://github.com/b44x/mir4ge-nginx) | A module for nginx with decoy files, detection of many missing pages, attack signatures and slow answers | You want it inside nginx, without another program |
| [proxea](https://github.com/proxea/proxea) | A defensive edge with a web application firewall and scoring, where every refusal looks like an ordinary 404 | You want attackers to learn nothing from a refusal |
| [AgentTarpit](https://github.com/Tenrion618/agent-tarpit) | An endless chain of decoys. Its author measured about 165,000 tokens in 15 steps with a simple agent | You want to study how agents behave |
| [AI Tarpit](https://github.com/rbidou/aitarpit) | A false company intranet with many techniques. Some speak to the agent | You want a trap apart from your real site |
| [ArtexPot](https://github.com/NebuSec/ArtexPot) | "Honeypots that hack the hacking agent back" | You do research. Attacking back can be illegal, ask a lawyer first |

## Where SableWarden differs

* It protects **a real site** and is not only a trap beside it.
* A planted password is tied to the address that received it, so it links the thief to whoever uses it later.
* It explains what happened to people who are not security experts, and can start with nothing but a log.
* **It never attacks back** and gives no orders to the attacker's AI. [Why](agents.md#attacking-back)

## Where others are ahead

* AgentTarpit published a measurement with an AI model. We have none yet.
* Cloudflare needs no server and no installation.
* A module inside nginx has no second program that can stop.
