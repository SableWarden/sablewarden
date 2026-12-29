# Other projects against AI attack agents

[All guides](README.md)

What others do, in short, from their own descriptions in December 2026. **We did not run these tools**, so this is no test and no ranking. Something wrong? Tell us in an [issue](https://github.com/SableWarden/sablewarden/issues).

| Project | What it says it does | Look at it when |
|---|---|---|
| [Cloudflare AI Labyrinth](https://developers.cloudflare.com/bots/additional-configurations/ai-labyrinth/) | Hidden links into a maze of generated pages, for crawlers that copy content | Your site is at Cloudflare and copying is your problem |
| [mir4ge-nginx](https://github.com/b44x/mir4ge-nginx) | A module for nginx with decoy files, detection of many missing pages, attack signatures and slow answers | You want it inside nginx, without another program |
| [agent-trap](https://github.com/iam1980/agent-trap) | Finds and tells apart AI agents with a false admin maze and passwords of its own for each visitor. For Docker, Express, Next.js and Cloudflare Workers | You want it inside an Express or Next.js app |
| [proxea](https://github.com/proxea/proxea) | A defensive edge with a web application firewall, scoring and planted passwords, where every refusal looks like an ordinary 404 | You want attackers to learn nothing from a refusal |
| [AgentTarpit](https://github.com/Tenrion618/agent-tarpit) | An endless chain of decoys. Its author measured about 165,000 tokens in 15 steps with a simple agent | You want to study how agents behave |
| [AI Tarpit](https://github.com/rbidou/aitarpit) | A false company intranet with many techniques. Some speak to the agent | You want a trap apart from your real site |
| [HaveIBeenArtexed](https://github.com/ferlosec/haveibeenartexed) | Compares logs, addresses and IIS servers with many published lists about ARTEX, and says how sure it is | You want to know whether it was ARTEX. It does not stand in front of your site |
| [ArtexPot](https://github.com/NebuSec/ArtexPot) | "Honeypots that hack the hacking agent back" | You do research. Attacking back can be illegal, ask a lawyer first |

## Where SableWarden differs

No single part of it is unique. agent-trap and proxea also plant passwords, for example. What we put together:

* It protects **a real site** and is not only a trap beside it.
* A planted password is tied to the address that received it, so the thief is linked to whoever uses it later.
* It explains what happened to people who are not security experts, and can start with nothing but a log.
* **It never attacks back** and gives no orders to the attacker's AI. [Why](agents.md#attacking-back)

More projects are in the list [awesome honeypots](https://github.com/paralax/awesome-honeypots).

## Where others are ahead

* AgentTarpit measured what its trap costs an agent in tokens. We only have [first runs](agent-runs.md) without that number.
* Cloudflare needs no server and no installation.
* A module inside nginx has no second program that can stop.
