# Where SableWarden is going

[Roadmap](../ROADMAP.md) | [All guides](README.md)

**Goal: the open standard for noticing AI attack agents on a website, good enough for a founder with one server and for a national CERT.**

## Why this direction

There are many open source attack agents and very few open tools against them. Large companies can buy protection. A person with one app cannot, and the agents do not care how small the target is.

We looked at how professionals work and took one lesson from each:

| Who | What they do well | What we take from it |
|---|---|---|
| [Artemis, CERT Polska](https://github.com/CERT-Polska/Artemis) | Checks many sites and turns the results into messages that owners understand | Plain language and a report ready to send |
| [n6, CERT Polska](https://github.com/CERT-Polska/n6) | Shares security data between organisations on a large scale | Open formats instead of our own |
| [MITRE ATT&CK](https://attack.mitre.org) | One vocabulary for all security teams | Findings carry technique numbers |
| [ThreatDefence](https://github.com/ThreatDefence/agentic-attack-detections) | Publishes rules together with their source and weak points | We say where a fact comes from and what we miss |

We are not connected with any of them.

## Our rules

1. **Behaviour before names.** A name is easy to change, a way of working is not.
2. **Evidence before action.** Only what an innocent person cannot have caused blocks automatically. A guess is shown as a guess.
3. **Publish the misses.** [The benchmark](benchmark.md) lists attackers that we do not see.
4. **Repair first, decoys second.** Decoys tell you about an attack. They do not close a hole.
5. **Never attack back.** [Why](agents.md#attacking-back)
6. **Data stays with its owner.** Nothing is sent anywhere unless the owner decides so.
7. **Useful without AI and without an account.**

## The next steps

| Step | Why |
|---|---|
| Runs of real agents in a closed network | [First runs](agent-runs.md) with one small model are done. The largest gap today: strong models and independent tests |
| Sharing proven attackers between installations that choose it | One site warns the others |
| An external security audit | Others should not have to trust our word |
| Signed releases and a list of components | Needed by companies and public bodies |

Order and dates are open. Public bodies usually ask for an audit, signed releases and someone responsible for support. We have none of these yet, and we will not claim otherwise.

## Free and paid

SableWarden is free and open source under Apache 2.0. The plan is a paid version for companies, with things that only larger teams need, for example many servers in one place, company sign in, roles and support. It does not exist yet.

## How to help

* Run an agent that you are allowed to run against your own test site and tell us what we missed.
* Send a false alarm. It is as valuable as a missed attack.
* Improve a text that is hard to understand.

[How to contribute](../CONTRIBUTING.md)
