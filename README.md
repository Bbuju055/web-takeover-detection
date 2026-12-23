# Detecting a web app takeover that finishes in minutes

> **Work in progress.** This is a learning project tested in a small lab, not a production rule.

If you’re new to this, start with [The note in the photo pile](docs/explainer.html). Download the file and open it in a browser. Try both rules and see where the story changes.

An attacker uploads a script to a web app, reads the database password from a config file, and queries the database. When that is automated, it can be over in seconds. This project asks how to detect the chain, how an attacker would get around the detection, and what should be fixed so the detection matters less.

## What I found

1. **The obvious rule depends on a cache setting.** "Script written, then config read, then database query, within 10 minutes" looks precise. With PHP's opcache off, every normal request reads the config and queries the database, so the rule fires on plugin installs and template caching. With opcache on, those false alarms go away, but it misses an attacker who loads the config the way the app does.
2. **"Same process" is luck.** PHP-FPM spreads requests over a pool of workers. In the recordings, grouping by process catches the plain attack but misses the same steps when a rename or an edited page puts them on different workers.
3. **Speed should set the response, not decide whether to alert.** Any time window can be waited out. This detector remembers the written file for 30 days and uses speed only to choose how to respond.
4. **There was very little time to act.** In `fast_chain`, the first request for the uploaded script raises `high`. The script connected to the database 5 ms later with opcache on and 11 ms later with it off. I replayed the logs afterwards, so I don't know when a live alert would have arrived.
5. **Opcache hid plugins from this detector too.** Once PHP has cached a new plugin file, it stops opening it, so the detector lost track of what the plugin did. It now remembers which page loaded the plugin and keeps watching that page. A plugin that loads on one page and acts on another is still missed. Both were recorded in the lab (`plugin_cached`, `plugin_cached_elsewhere`).

## Results

| Recording | Attacks that raised a ticket or page | False alarms |
|---|---|---|
| Opcache on | 8 of 11 | 2 of 4 |
| Opcache off | 9 of 11 | 2 of 4 |

A plugin install raised a ticket. A self-update would have paged someone. Four harmless scenarios can't tell me how often that would happen on a real site.

I also made the app's code read-only to the web user and had nginx refuse direct PHP requests in the upload, cache and plugin folders. That stopped all nine file attacks. I couldn't install a harmless plugin from the admin page either. The stolen password and SQL injection still worked.

## Run it

You only need Python 3.10 or later. The captured telemetry is included.

```
python evaluate.py
python evaluate.py -v
python -m unittest
```

`-v` prints each alert with its timeline. The tests check which file triggered the alert, the order of events and what the detector told me to do.

`evaluate.py` exits with 1 on a mismatch. A recording has to show the 403 or the failed write to count as stopped.

To record the telemetry again you need Docker. Run these from the project folder. They replace the recordings for that mode.

```
python lab/capture.py opcache_on
python lab/capture.py opcache_off
python lab/capture.py hardened
```

To record only some scenarios, add their names, for example `python lab/capture.py opcache_on plugin_cached`.

**The lab app is vulnerable on purpose.** It only listens on localhost, and its containers are removed after each run. The "attack" scripts are harmless stand-ins: they perform fixed actions, accept no commands and return no data.

## How it works

```
PHP-FPM calls ─┐                 ┌─ naive.py  ─┐
               ├─ normalize.py ──┤             ├─ evaluate.py ── expected.tsv
Postgres log ──┘                 └─ detect.py ─┘
```

| Part | Job |
|---|---|
| `lab/` | nginx, PHP-FPM with four workers, and Postgres. Records system calls with strace, plus the database's statement log |
| `detector/normalize.py` | Turns raw logs into simple events. This is the only file to replace for another sensor |
| `detector/naive.py` | The obvious rule, for comparison |
| `detector/detect.py` | The detector |
| `evaluate.py` | Runs both on every scenario and checks the results |
| `docs/design-decisions.md` | Why it's built this way, how to evade it, and what's untested |

| Alert level | Meaning | Response |
|---|---|---|
| `log` | No ticket or page. This includes runs where the detector saw nothing | None |
| `review` | The app included a new script that did something unusual | Ticket |
| `high` | Someone requested a newly written script directly, or an address that isn't the app used its database account | Page a human. Block the script's path, or rotate the password and block the client |
| `critical` | A directly requested new script also read the credentials or ran an unusual query | Isolate the app and rotate the database password |

For the trade-offs and the cases I missed, see the [design decisions](docs/design-decisions.md).

## Next

- [ ] Link cached plugins that act on a different page from the one that loaded them
- [ ] Record the stolen password being used from a separate machine
- [ ] Replace strace with a sensor that could run in production (Falco or Tetragon)
- [ ] Test with a real CMS and real plugin updates
- [ ] Support persistent database connections
- [ ] Check written files against the vendor's release hashes, to quiet self-updates
