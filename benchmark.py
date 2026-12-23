"""Time one pass over the recordings. Measure memory in a separate pass."""
import statistics, timeit, tracemalloc
from evaluate import ATTACK, BENIGN, Baseline, Detector, load


def main():
    runs = []
    for mode in ("opcache_on", "opcache_off"):
        base = Baseline.learn(load(mode, "baseline"))
        for name in ["baseline"] + BENIGN + ATTACK:
            runs.append((base, load(mode, name)))

    def replay():
        for base, events in runs:
            Detector(base).run(events)

    count = sum(len(events) for _, events in runs)
    seconds = statistics.median(timeit.repeat(replay, number=1, repeat=11))
    tracemalloc.start()
    replay()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(f"{count} events, {seconds * 1000:.1f} ms median, {peak / 1024:.0f} KiB peak traced memory")


if __name__ == "__main__":
    main()
