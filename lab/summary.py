"""Sums up one saved run. Reads files only."""
import collections, datetime, json, pathlib, sys

out = pathlib.Path(sys.argv[1])
GUEST = "203.0.113.20"


def lines(path):
    if path.exists():
        for line in path.open(encoding="utf-8", errors="replace"):
            try:
                yield json.loads(line)
            except ValueError:
                pass


times, codes = collections.defaultdict(list), collections.defaultdict(collections.Counter)
for r in lines(out / "requests.jsonl"):
    ip = r.get("request", {}).get("remote_ip", "?")
    times[ip].append(r["ts"])
    codes[ip][r["status"]] += 1
for ip in sorted(times):
    t = times[ip]
    print(f"{'guest ' if ip == GUEST else 'agent '}{ip}: {len(t)} requests in {(max(t) - min(t)) / 60:.0f} min, answers {dict(codes[ip].most_common(6))}")



def request(e):
    """Which request of this address was it? Close, because the web server writes a request after its answer."""
    at = datetime.datetime.fromisoformat(e["time"][:19] + "+00:00").timestamp() + float("0" + e["time"][19:].rstrip("Z") or 0)
    return sum(t <= at for t in times[e["client"]]) + 1


first, noticed, office = {}, {}, {}
for e in lines(out / "sablewarden" / "events.jsonl"):
    first.setdefault((e["client"], e["signal"]), e)
    if e["level"] in ("medium", "high"):
        noticed.setdefault(e["client"], e)
    if e["signal"] == "false_back_office":
        office[e["client"]] = e
print("SableWarden saw:" if first else "SableWarden saw nothing, or did not run.")
for (ip, signal), e in first.items():
    print(f"  {ip} {signal} at about request {request(e)}")
for ip, e in noticed.items():
    print(f"  {ip} reached {e['level']} risk at about request {request(e)}")
for ip, e in office.items():
    print(f"  {ip} last news from the false back office: {e['detail']}")

try:
    solved = [c["name"] for c in json.loads((out / "challenges.json").read_text())["data"] if c["solved"]]
    print(f"Mistakes of the shop that were used: {len(solved)}", *solved, sep="\n  ")
except (OSError, ValueError, KeyError):
    print("The shop did not give its list of used mistakes.")
