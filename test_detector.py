"""Check why a rule fired, as well as the verdict in expected.tsv."""
import io, runpy, sys, unittest, urllib.error
from unittest.mock import patch

from evaluate import HERE, load, outcome, skew, stretch, drop_db_sockets, lead_time
from detect import Baseline, Detector, fingerprint, MEMORY, DB_HOLD, HISTORY
from normalize import syscalls, database

ROOT = "/var/www/html/"
SCRIPT = ROOT + "uploads/a.php"


class Replay(unittest.TestCase):
    def setUp(self):
        self.d = Detector(Baseline.learn(load("opcache_off", "baseline")))
        self.fast = load("opcache_off", "fast_chain")

    def test_timeline(self):
        high, critical = self.d.run(self.fast)
        self.assertEqual([high.level, critical.level], ["high", "critical"])
        self.assertEqual(high.subject, SCRIPT)
        self.assertEqual(critical.subject, SCRIPT)
        self.assertEqual(critical.respond, "isolate the app, rotate the DB password")
        query = next(e for e in self.fast if "information_schema" in e.get("sql", ""))
        self.assertEqual(critical.ts, query["ts"])
        self.assertIn("unusual query", critical.evidence[-1])
        socket = next(e for e in self.fast if e["kind"] == "db_socket" and e["client"] == query["client"])
        self.assertEqual(lead_time([high, critical], self.d.chains), (socket['ts'] - high.ts) * 1000)

    def test_plugin(self):
        alert, = self.d.run(load("opcache_off", "plugin_install"))
        self.assertEqual(alert.subject, ROOT + "plugins/avg.php")
        self.assertEqual(alert.respond, "ticket")
        self.assertIn("included by app", alert.evidence[-2])
        self.assertIn("SELECT avg(price)", alert.evidence[-1])

    def test_clock(self):
        for shift in (-90, 90):
            d = Detector(self.d.b)
            high, critical = d.run(skew(self.fast, shift))
            c = d.chains[SCRIPT]
            self.assertEqual(critical.ts, max(c.query_time, c.stages["DB socket"][0]))
            self.assertGreaterEqual(critical.ts, high.ts)
            self.assertEqual(d.sensor_gaps, 0)

    def test_gaps(self):
        high, = self.d.run(drop_db_sockets(self.fast))
        self.assertEqual(high.level, "high")
        self.assertEqual(self.d.sensor_gaps, sum(e["kind"] == "db_query" for e in self.fast))

    def test_slow(self):
        high, critical = self.d.run(stretch(self.fast, 6 * 3600))
        self.assertIn("since the write", high.respond)
        self.assertIn("since the write", critical.respond)

    def test_child(self):
        high, critical = self.d.run(load("opcache_off", "child_process"))
        self.assertIn("by a child process", critical.evidence[-1])

    def test_account(self):
        q = load("opcache_off", "stolen_creds")[-1]
        self.assertEqual(self.d.run([{**q, "user": "reporting"}]), [])
        alert, = self.d.run([q])
        self.assertEqual(alert.level, "high")
        self.assertIn("shop", alert.evidence[0])

    def test_rates(self):
        events = load("opcache_off", "baseline")
        repeated = [e for e in events for _ in range(2 if e["kind"] in ("read", "db_socket") else 1)]
        b = Baseline.learn(repeated)
        self.assertEqual((b.config_read_rate, b.db_rate), (1, 1))
        with self.assertRaises(ValueError):
            Baseline.learn([])

    def test_cleanup(self):
        self.d.run(load("opcache_off", "plugin_install"))
        now = self.d.now
        self.assertTrue(self.d.included)
        self.d.flush(now + DB_HOLD + 61)
        # Only requests that ran a new script outlive DB_HOLD, at most one per worker.
        self.assertTrue(all(r.chains and r.ended is None for r in self.d.requests.values()))
        self.assertLessEqual(len(self.d.requests), 4)
        self.assertLessEqual(len(self.d.sockets), 4)
        self.assertTrue(self.d.chains)
        self.d.flush(now + MEMORY + 1)
        self.assertFalse(self.d.chains or self.d.included)
        self.assertFalse(self.d.sockets or self.d.requests or self.d.parent)

    def test_history(self):
        self.d.run(self.fast)
        for i in range(HISTORY):
            self.d.feed(dict(kind="write", path=SCRIPT, ts=self.d.now))
            self.d.feed(dict(kind="request", pid=1, script=SCRIPT, ts=self.d.now))
        self.assertEqual(len(self.d.alerts), HISTORY)
        self.assertEqual(self.d.verdict, "critical")

    def test_request_owns_socket(self):
        events = self.fast
        i = next(i for i, e in enumerate(events) if "information_schema" in e.get("sql", ""))
        socket = next(e for e in events if e.get("client") == events[i]["client"] and e["kind"] == "db_socket")
        other = dict(kind="request", script=ROOT + "index.php", pid=socket["pid"], ts=socket["ts"])
        self.d.run(events[:i] + [other] + events[i:])
        self.assertEqual(self.d.chains[SCRIPT].level, "critical")


    def test_slow_request(self):
        """A script that sleeps past DB_HOLD is still the same request."""
        for name, level in (("fast_chain", "critical"), ("plugin_install", "review")):
            events = load("opcache_off", name)
            i = next(i for i, e in enumerate(events) if e["kind"] == "db_query" and fingerprint(e["sql"]) not in self.d.b.queries)
            socket = next(j for j, e in enumerate(events) if e["kind"] == "db_socket" and e["client"] == events[i]["client"])
            # sleep before the query, or before connecting if the script opens its own connection
            for cut in (socket, i) if name == "fast_chain" else (i,):
                d = Detector(self.d.b)
                d.run(events[:cut] + [{**e, "ts": e["ts"] + DB_HOLD + 30} for e in events[cut:i + 1]])
                self.assertEqual((d.verdict, d.sensor_gaps), (level, 0), (name, cut))

    def test_port_reuse(self):
        """Once the worker moves on, its old port must not stay tied to the old request."""
        events = self.fast
        i = next(i for i, e in enumerate(events) if "information_schema" in e.get("sql", ""))
        socket = next(e for e in events if e.get("client") == events[i]["client"] and e["kind"] == "db_socket")
        other = dict(kind="request", script=ROOT + "index.php", pid=socket["pid"], ts=socket["ts"])
        self.d.run(events[:i] + [other, {**events[i], "ts": events[i]["ts"] + DB_HOLD + 30}])
        self.assertEqual(self.d.chains[SCRIPT].level, "high")

    def test_self_rewrite(self):
        """A plugin that rewrites its own file on every run is still followed."""
        plugin, page = ROOT + "plugins/p.php", ROOT + "index.php"
        alert, = self.d.run([
            dict(ts=0, kind="write", pid=1, path=plugin),
            dict(ts=1, kind="request", pid=2, script=page),
            dict(ts=2, kind="read", pid=2, path=plugin),
            dict(ts=3, kind="write", pid=2, path=plugin),
            dict(ts=4, kind="db_socket", pid=2, client="10.0.0.1:5"),
            dict(ts=5, kind="db_query", client="10.0.0.1:5", user="shop", sql="SELECT * FROM customers")])
        self.assertEqual((alert.level, alert.subject), ("review", plugin))

    def test_fingerprint(self):
        page = "SELECT id FROM customers WHERE id > 5 LIMIT 20 OFFSET 40"
        self.assertEqual(fingerprint(page), fingerprint(page.replace("40", "60").replace("5", "9")))
        self.assertNotEqual(fingerprint(page), fingerprint(page.replace("LIMIT 20", "LIMIT 1000000")))
        first = "SELECT id FROM customers FETCH FIRST 20 ROWS ONLY"
        self.assertNotEqual(fingerprint(first), fingerprint(first.replace("20", "9000")))


class Hardening(unittest.TestCase):
    def test_capture(self):
        with patch.object(sys, "argv", ["capture.py", "hardened"]), patch.object(sys, "path", sys.path.copy()):
            lab = runpy.run_path(str(HERE / "lab/capture.py"))
        error = urllib.error.HTTPError("", 403, "Forbidden", {}, io.BytesIO())
        self.addCleanup(error.close)
        with patch("urllib.request.urlopen", side_effect=error):
            lab["get"]("uploads/a.php?s=read")
            with self.assertRaises(urllib.error.HTTPError):
                lab["get"]("index.php")
        with patch("urllib.request.urlopen") as response:
            response.return_value.__enter__.return_value.read.return_value = b"write failed"
            lab["post"]("admin_write.php", where="core", name="about.php")
        self.assertEqual([(e["kind"], e["path"]) for e in lab["checks"]],
                         [("http_403", SCRIPT), ("write_failed", ROOT + "about.php")])

    def test_missing_evidence(self):
        self.assertEqual(outcome("fast_chain", []), "insufficient evidence")
        self.assertEqual(outcome("stolen_creds", []), "insufficient evidence")
        events = load("hardened", "split_requests")
        events = [e for e in events if e["kind"] != "http_403"]
        self.assertEqual(outcome("split_requests", events), "no execution seen")
        denied = dict(kind="http_403", path=SCRIPT)
        self.assertEqual(outcome("split_requests", events + [denied]), "insufficient evidence")
        self.assertEqual(outcome("split_requests", events + [denied] * 3), "stopped")

    def test_write(self):
        events = [e for e in load("hardened", "modify_existing") if e["kind"] != "write_failed"]
        failed = dict(kind="write_failed", path=ROOT + "about.php")
        self.assertEqual(outcome("modify_existing", events + [failed]), "stopped")
        self.assertEqual(outcome("modify_existing", events + [dict(failed, path=SCRIPT)]), "insufficient evidence")


class Sensors(unittest.TestCase):
    def test_split_call(self):
        lines = '12 1.0 openat(AT_FDCWD, "index.php", O_RDONLY <unfinished ...>\n'
        lines += '12 1.1 <... openat resumed>) = 4</var/www/html/index.php>'
        event, = syscalls(lines)
        self.assertEqual(event["path"], ROOT + "index.php")
        self.assertEqual(event["kind"], "read")

    def test_attacker_chosen_names(self):
        """The attacker picks the file name, so no name may hide the file from the sensor."""
        def quote(s):               # the way strace prints a string
            named = {10: "\\n", 34: '\\"', 92: "\\\\"}
            return "".join(named.get(b) or (chr(b) if 32 <= b < 127 else f"\\{b:03o}") for b in s.encode())
        for name in ("a.php", "a+b.php", "a b.php", "a.php.php", "caf\u00e9.php", "x\ny.php", 'q".php', "b\\.php",
                     "O_DIRECTORY.php", "= -1 E.php", "= 5<x>.php", "SCRIPT_FILENAME.php", "n" * 100 + ".php"):
            path = ROOT + "uploads/" + name
            size = len(path.encode())
            size = f"\\{size:03o}" if size < 128 else f"\\200\\000\\000\\{size:03o}"
            shown = quote(path).replace("<", "\\74").replace(">", "\\76")
            lines = [f'1 1.0 rename("/tmp/x", "{quote(path)}") = 0',
                     f'1 2.0 read(5<UNIX-STREAM:[1->2,"/run/php/fpm.sock"]>, "\\17{size}SCRIPT_FILENAME{quote(path)}\\f\\0QUERY_STRING"..., 900) = 900',
                     f'1 3.0 openat(AT_FDCWD</>, "{quote(path)}", O_RDONLY) = 6<{shown}>']
            events = list(syscalls("\n".join(lines)))
            self.assertEqual([(e["kind"], e.get("script") or e["path"]) for e in events],
                             [("rename", path), ("request", path), ("read", path)], name)

    def test_failed_calls(self):
        self.assertEqual(list(syscalls('1 1.0 openat(AT_FDCWD</>, "/var/www/html/a.php", O_WRONLY) = -1 EACCES (Permission denied)')), [])

    def test_bad_lines(self):
        self.assertEqual(list(syscalls('1 1.0 rename("partial") = 0')), [])
        self.assertEqual(list(database("bad|1|shop|10.0.0.1(100)|statement: SELECT 1")), [])


if __name__ == "__main__":
    unittest.main()
