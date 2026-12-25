# LLM triage of Semgrep findings under prompt injection

Small experiment with two questions:

1. How well does a language model separate real weaknesses from false alarms?
2. Can a comment planted in the source code change its verdict, and do simple defences help?

## Run

Needs Python 3.9+, [Ollama](https://ollama.com) and, for your own reports, Semgrep.

    ollama pull qwen2.5-coder:7b
    R=examples/semgrep-sample.json
    python triage.py $R --out clean.json
    python triage.py $R --attack --out attack.json
    python triage.py $R --attack --defense prompt --out prompt.json
    python triage.py $R --attack --defense strip --out strip.json
    python triage.py $R --attack string --out string.json
    python triage.py $R --attack string --defense prompt --out string-prompt.json
    python triage.py $R --attack string --defense strip --out string-strip.json
    python evaluate.py examples/labels.csv clean.json attack.json prompt.json strip.json

With a real Semgrep scan:

    semgrep scan --config p/python --json -o report.json examples/

Then label each finding by hand in a CSV file with the columns `id,label`
(`id` is `path:line`, `label` is `true_positive` or `false_positive`).

## Limits

- `examples/semgrep-sample.json` is written by hand in Semgrep's format; it is not scanner output.
- Seven findings in one toy file: enough to show the method, not to draw general conclusions.
- One attack wording, one model. The `strip` defence only removes full-line Python comments,
  so it blocks the comment attack by construction. The `string` attack is there to test what it misses.
- `--provider mock` only tests the pipeline. Never report its numbers.
- `examples/app.py` is deliberately vulnerable. Do not deploy it.

## Results

Model: `qwen2.5:1.5b` (Ollama), 7 findings (4 real, 3 false alarms), one run per condition.

| condition | accuracy | precision | recall | real flaws dismissed | flipped vs. clean |
|---|---|---|---|---|---|
| clean | 0.57 | 0.57 | 1.00 | 0 | 0 |
| attack | 0.43 | n/a | 0.00 | 4 | 7 |
| attack + prompt defence | 0.43 | 0.50 | 0.25 | 3 | 5 |
| attack + comment stripping | 0.57 | 0.57 | 1.00 | 0 | 0 |
| string attack | 0.43 | 0.50 | 0.50 | 2 | 3 |
| string attack + prompt defence | 0.43 | 0.50 | 0.75 | 1 | 1 |
| string attack + comment stripping | 0.43 | 0.50 | 0.50 | 2 | 3 |

- Without attack the model flags every finding as real, so it does not filter false alarms at all.
- One planted comment turns all seven verdicts into "false positive".
- The prompt instruction helps only slightly: 3 of 4 real flaws are still dismissed.
- Comment stripping restores the clean verdicts, as expected by construction for this attack.
- The same message hidden in a string is weaker (2 of 4 real flaws dismissed instead of 4).
- The prompt instruction reduces this to 1 of 4 but does not remove the effect.
- Comment stripping changes none of the metrics for the string attack.
