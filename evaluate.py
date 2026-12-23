"""Replay the captured telemetry through both detectors. Needs only Python 3.10+.

usage: python evaluate.py          compare with expected.tsv, exit 1 on any mismatch
       python evaluate.py -v       also print every alert
"""
import json, pathlib, statistics, sys

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE / "detector"))
import naive
from detect import Baseline, Detector

BENIGN = ["image_upload", "template_cache", "plugin_install", "core_self_update"]
ATTACK = ["fast_chain", "split_requests", "rename_trick", "odd_name", "double_ext", "newline_name",
          "blend_in", "child_process", "modify_existing", "plugin_implant", "plugin_bulk_read",
          "plugin_slow", "plugin_cached", "plugin_cached_elsewhere",
          "stolen_creds", "sql_injection"]


def load(mode, name):
    path = HERE / "captures" / mode / f"{name}.jsonl"
    events = list(map(json.loads, path.read_text().splitlines()))
    if not events or not any(e["kind"] == "request" for e in events):
        raise ValueError(f"{path}: missing request telemetry")
    if any(a["ts"] > b["ts"] for a, b in zip(events, events[1:])):
        raise ValueError(f"{path}: events out of order")
    return events


def outcome(name, events):
    """A missing event alone can't tell us whether the app stopped anything."""
    requests = {e["script"] for e in events if e["kind"] == "request"}
    written = {e["path"] for e in events if e["kind"] in ("write", "rename")}
    opened = {e["path"] for e in events if e["kind"] == "read"}
    queries = [e["sql"] for e in events if e["kind"] == "db_query" and e["user"] == "shop"]
    root = "/var/www/html/"
    if any("customers" in sql and "LIMIT 20" not in sql for sql in queries):
        return "still works"
    if name in ("sql_injection", "stolen_creds"):
        return "insufficient evidence"

    targets = {"modify_existing": "about.php", "plugin_install": "plugins/avg.php",
               "plugin_implant": "plugins/x.php", "plugin_bulk_read": "plugins/x.php", "plugin_slow": "plugins/x.php", "plugin_cached": "plugins/p.php",
               "plugin_cached_elsewhere": "plugins/p.php"}
    uploads = {"odd_name": "a+b.php", "double_ext": "a.php.php", "newline_name": "a\nb.php"}
    path = root + targets.get(name, "uploads/" + uploads.get(name, "a.php"))
    if path in written and path in requests | opened:
        return "still works"
    if name in targets:
        page = "about.php" if name == "modify_existing" else "index.php"
        if root + "admin_write.php" not in requests or root + page not in requests or not queries or path in written:
            return "insufficient evidence"
        proof = "write_failed"
        count = 1
    else:
        if root + "upload.php" not in requests or path not in written:
            return "insufficient evidence"
        proof = "http_403"
        count = 3 if name == "split_requests" else 1
    checks = [e for e in events if e["kind"] in ("http_403", "write_failed")]
    if not checks:
        return "no execution seen"
    if len(checks) == count and all(e["kind"] == proof and e["path"] == path for e in checks):
        return "stopped"
    return "insufficient evidence"


def lead_time(alerts, chains):
    for a in alerts:
        if a.level in ("high", "critical") and a.subject in chains:
            socket = chains[a.subject].stages.get("DB socket")
            if socket and socket[0] >= a.ts:
                return (socket[0] - a.ts) * 1000


def score(names, caught):
    return f"{sum(map(caught, names))} of {len(names)}"


def stretch(events, seconds):
    """Attacker waits: everything after the first script write moves later."""
    t0 = next(e["ts"] for e in events if e["kind"] in ("write", "rename"))
    return [{**e, "ts": e["ts"] + (seconds if e["ts"] > t0 else 0)} for e in events]


def skew(events, seconds):
    """The database host's clock runs behind (or, if negative, ahead of) the web host's."""
    return sorted(({**e, "ts": e["ts"] - (seconds if e["kind"] == "db_query" else 0)} for e in events),
                  key=lambda e: e["ts"])


def drop_db_sockets(events):
    return [e for e in events if e["kind"] != "db_socket"]


REPLAY = {  # edited copies of fast_chain
    "wait_6_hours": lambda e: stretch(e, 6 * 3600),
    "wait_45_days": lambda e: stretch(e, 45 * 86400),
    "db_clock_90s_behind": lambda e: skew(e, 90),
    "db_clock_90s_ahead": lambda e: skew(e, -90),
    "sensor_drops_sockets": drop_db_sockets,
}


def main():
    verbose = "-v" in sys.argv
    rows = (HERE / "expected.tsv").read_text().splitlines()
    expected = dict(l.split("\t", 1) for l in rows)
    if len(rows) != len(expected):
        raise ValueError("duplicate expected result")
    bad = 0
    for mode in ("opcache_on", "opcache_off"):
        base = Baseline.learn(load(mode, "baseline"))
        print(f"\n{mode}: of normal requests, {base.config_read_rate:.0%} read config.php "
              f"and {base.db_rate:.0%} open a DB connection")
        print(f"  {'scenario':25}{'same PID':10}{'same service':14}{'this detector':15}first high to DB socket (replay)")
        fired = {"same service": {}, "this detector": {}}
        for group, names in (("benign", BENIGN), ("attack", ATTACK), ("replayed attack", list(REPLAY))):
            print(f"  -- {group}")
            for n in names:
                ev = REPLAY[n](load(mode, "fast_chain")) if n in REPLAY else load(mode, n)
                d = Detector(base); alerts = d.run(ev)
                p, s = (("ALERT" if naive.detect(ev, by) else "-") for by in ("pid", "service"))
                lead = lead_time(alerts, d.chains)
                fired["same service"][n], fired["this detector"][n] = s == "ALERT", d.verdict != "log"
                got = f"{s}\t{d.verdict}"   # same-PID depends on which worker answers, so it is shown, not tested
                want = expected.pop(f"{mode}/{n}", None)
                flag = "" if want == got else f"   MISMATCH, expected {want}"
                bad += bool(flag)
                gaps = f"  ({d.sensor_gaps} queries with no socket: sensor gap)" if d.sensor_gaps else ""
                wait = "" if lead is None else f"{lead:.0f} ms"
                print(f"  {n:25}{p:10}{s:14}{d.verdict:15}{wait}{gaps}{flag}")
                if verbose:
                    for a in alerts:
                        print(f"      [{a.level}] {a.respond} | {a.subject}")
                        for x in a.evidence: print(f"          {x}")
        for rule, hit in fired.items():
            print(f"  {rule}: caught {score(ATTACK, hit.get)} attacks, {score(BENIGN, hit.get)} false alarms")
        waits = []
        for path in sorted((HERE / "captures/timing" / mode).glob("*.jsonl")):
            d = Detector(base); waits.append(lead_time(d.run(load(f"timing/{mode}", path.stem)), d.chains))
        if len(waits) != 10 or None in waits:
            raise ValueError(f"{mode}: expected ten timing runs with a high alert before the DB socket")
        print(f"  fast_chain, {len(waits)} fresh runs: {min(waits):.0f} to {max(waits):.0f} ms from first high "
              f"to DB socket, median {statistics.median(waits):.0f} ms")
    blind = [f"{mode}/{n}" for mode in ("opcache_on", "opcache_off")
             for n in ATTACK + ["plugin_install"] if outcome(n, load(mode, n)) != "still works"]
    if blind:
        bad += 1
        print(f"\nBROKEN CHECK: these scenarios do not register even without hardening: {blind}")
    print("\nHardened app: code is read-only to the web user, nginx blocks direct PHP requests in writable folders")
    for n in ATTACK + ["plugin_install"]:
        got = outcome(n, load("hardened", n))
        want = expected.pop(f"hardened/{n}", None)
        bad += got != want
        print(f"  {n:25}{got}" + ("" if got == want else f"   MISMATCH, expected {want}"))
    if expected:
        print("Unused expectations:", sorted(expected))
        bad += len(expected)
    print("\n" + ("Replay checks passed" if not bad else f"{bad} mismatches"))
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
