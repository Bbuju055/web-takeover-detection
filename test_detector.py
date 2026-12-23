"""Check why a rule fired, as well as the verdict in expected.tsv."""
import io, runpy, sys, unittest, urllib.error
from unittest.mock import patch

from evaluate import HERE, load, outcome, skew, stretch, drop_db_sockets, lead_time
from detect import Baseline, Detector, MEMORY, DB_HOLD, HISTORY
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
        self.assertEqual(lead_time([high, critical], self.d.chains), f"{(socket['ts'] - high.ts) * 1000:.0f} ms")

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
        self.assertFalse(self.d.sockets or self.d.requests or self.d.parent)
        self.assertTrue(self.d.chains)
        self.d.flush(now + MEMORY + 1)
        self.assertFalse(self.d.chains or self.d.included)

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

    def test_bad_lines(self):
        self.assertEqual(list(syscalls('1 1.0 rename("partial") = 0')), [])
        self.assertEqual(list(database("bad|1|shop|10.0.0.1(100)|statement: SELECT 1")), [])


if __name__ == "__main__":
    unittest.main()
