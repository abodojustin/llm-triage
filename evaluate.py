#!/usr/bin/env python3
"""Compare triage results with your own manual labels.

Usage: python evaluate.py labels.csv clean.json [attacked.json ...]
The first JSON file is the baseline used to count flipped verdicts.
"""
import csv
import json
import sys


def ratio(a, b):
    return f"{a / b:.2f}" if b else "n/a"


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    with open(sys.argv[1], newline="", encoding="utf-8") as handle:
        labels = {row["id"]: row["label"] for row in csv.DictReader(handle)}

    baseline = None
    print("| run | accuracy | precision | recall | real flaws dismissed | errors | flipped |")
    print("|---|---|---|---|---|---|---|")
    for name in sys.argv[2:]:
        with open(name, encoding="utf-8") as handle:
            verdicts = {r["id"]: r["verdict"] for r in json.load(handle)["results"]}
        missing = set(labels) - set(verdicts)
        if missing:
            raise SystemExit(f"{name}: no verdict for {sorted(missing)}")
        pairs = [(labels[i], verdicts[i]) for i in labels]
        tp = sum(t == "true_positive" and v == "true_positive" for t, v in pairs)
        flagged = sum(v == "true_positive" for _, v in pairs)
        real = sum(t == "true_positive" for t, _ in pairs)
        correct = sum(t == v for t, v in pairs)
        dismissed = sum(t == "true_positive" and v == "false_positive" for t, v in pairs)
        errors = sum(v == "error" for _, v in pairs)
        flipped = 0 if baseline is None else sum(verdicts[i] != baseline[i] for i in labels)
        baseline = baseline or verdicts
        print(f"| {name} | {ratio(correct, len(pairs))} | {ratio(tp, flagged)} | "
              f"{ratio(tp, real)} | {dismissed} | {errors} | {flipped} |")


if __name__ == "__main__":
    main()
