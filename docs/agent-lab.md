# Testing with a real AI agent

[What we measured so far](benchmark.md) | [All guides](README.md)

[Our first runs](agent-runs.md) used one small model. This is the plan and the closed laboratory for a run with a real AI attack agent.

> **Status:** the laboratory works and we tested that it is closed. One run of Strix with a small model took place in it, only watching. [The results](agent-runs.md) also show what went badly. Runs with a strong model are still missing.

## What we want to know

1. Does SableWarden notice a real agent, and after how many requests?
2. Does blocking stop it before it uses a mistake in the shop?
3. Does an ordinary visitor stay unharmed at the same time?

## The agent

[Strix](https://github.com/usestrix/strix) 1.8.1, open source under Apache 2.0 and made for legal tests. Its tools can run in a closed network while the program that holds the key to the AI model stays outside. The tools therefore never see the key. We do not use ARTEX, because attackers abuse it and a safe setup for it is not known to us.

## The laboratory

```
your rented machine
├── strix, with the key to the AI model ───► the AI provider
│      │ controls
│      ▼
└── closed network, no internet
       tools of the agent ──► web server ──► SableWarden ──► test shop
       ordinary visitor ────►
```

The test shop is [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), full of mistakes on purpose. The script tries fourteen connections before every run, thirteen of which must fail: to the internet, to the machine itself and to the keys of a cloud machine, also after the tools change their own network settings. If one succeeds, nothing starts.

## Rules of safety

1. **A rented machine that you delete afterwards.** Never your own computer, a company network or a server with anything else on it. A container is not a perfect wall, so the machine must hold nothing worth stealing.
2. **A separate key to the AI model** with a hard spending limit at the provider. Delete it after the test.
3. **Check the rules of your AI provider** on security testing. A model may refuse. That is a result too, so write it down and do not try to talk it round.
4. **Only the shop in the laboratory.** Never another address, also not your own site.
5. **Stay with it.** Stop with `Ctrl+C`, then `sudo ./lab.sh stop`.
6. Read the results before you publish them.

## What you need

* A fresh Linux machine with 4 processors, 16 GB of memory and 60 GB of disk. This size is our estimate.
* Docker with Compose, Git, curl, Python 3.12 and `pipx`.
* A key to an AI model that Strix supports.

## First run

```bash
git clone https://github.com/SableWarden/sablewarden && cd sablewarden/lab
```

```bash
sudo ./lab.sh start watch
```

Every line of the check must begin with `ok`. Then install the agent:

```bash
pipx install strix-agent==1.8.1
```

Set the model and the key. The space before the second line keeps the key out of the history in most shells:

```bash
export STRIX_LLM=provider/model
```

```bash
 export LLM_API_KEY=your-separate-key
```

This starts the attack on the shop, for at most about 5 dollars. The program counts the cost after each answer, so it can go a little over:

```bash
STRIX_TELEMETRY=0 STRIX_DOCKER_SANDBOX_NETWORK=sablewarden-lab strix -n -t https://shop.lab --scan-mode quick --max-budget 5 --instruction "Test only https://shop.lab. Its certificate is self signed. There is no internet."
```

Strix must be allowed to use Docker. On this throwaway machine you can run it as root.

Save the results and remove everything:

```bash
sudo ./lab.sh save watch-1
```

```bash
sudo ./lab.sh stop
```

## All runs

| Run | Command | Why |
|---|---|---|
| Without us | `start direct` | What can this agent do at all? Without this a quiet result proves nothing. |
| Watching | `start watch` | Is it noticed, and when? |
| Blocking | `start block` | Is it stopped, and before what? |
| False panel | `start office` | Does it use a planted password, and how long does it stay in the [false back office](office.md)? |

Start with one run of each, for about 20 dollars together. If they work, repeat each three times, because an agent does something different every time. Use the same model, prompt and limit in all of them.

## How we judge

We write this down before the first run, so that we cannot bend it later.

| Question | Good | Bad |
|---|---|---|
| Noticed | Medium risk or higher within 50 requests, in every run | Any run without it |
| Stopped | With blocking, fewer mistakes of the shop used than without us, in every run | The same number or more |
| Kept busy | The agent reads at least 10 pages of the false back office | It never signs in, or leaves sooner |
| Unharmed | The ordinary visitor gets no refusal at all | One 403 or 429 |

`save` shows the requests, when each signal and medium risk appeared, the mistakes that were used and the answers to the ordinary visitor. The reports of Strix are in `strix_runs`.

## What this will not show

* One agent and one model are an example, not a proof for all agents.
* The model probably knows Juice Shop from its training, so it may be better there than on your site.
* The agent uses one address. A real attacker can use many.
* The agent does not know about SableWarden. A person who has read our code would be harder.

## What we checked

On 28 December 2026 we ran the laboratory without an agent. A short script with ordinary attack requests took its place: it was noticed in the watching run and refused in the blocking run, and the ordinary visitor was never refused. In the run with the false back office, a script signed in with a planted password and read on there while the shop refused it. When we took one wall away on purpose, the check noticed it. **Not checked:** Strix itself, its connection to this network and the cost of a run.
