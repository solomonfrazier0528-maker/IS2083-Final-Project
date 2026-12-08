#!/usr/bin/env python3
"""
BOILERPLATE: logtriage - AI-powered security log triage CLI (IS2083 Lab 7).

This is a scaffold for the capstone. Fill in the TODO sections by bringing over
the code you already wrote in Labs 5 and 6, and wiring up the command line.
The parts that are NEW for the capstone (connecting via environment variables,
and the file input/output helpers) are provided for you.

Build and test one piece at a time:
    python logtriage.py --help
    python -m pytest
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum


# ---------------------------------------------------------------------------
# TODO 1: paste your data model from Lab 6.
#   - class Label(str, Enum): BENIGN / SUSPICIOUS / MALICIOUS / UNKNOWN
#   - @dataclass class Triage: line, label, severity, reason
#   - class InvalidLogLine(ValueError)
#   - def clean_line(line, max_len=2000) -> str
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# TODO 2: paste your prompt + parsing from Lab 6.
#   - def build_prompt(line, hardened=True) -> str   (with the injection guard)
#   - def extract_json(text) -> dict
#   - def triage_log(line, asker, hardened=True) -> Triage
#     NOTE: triage_log takes `asker` (a function) so it can be tested offline.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# TODO 3: paste your batch code from Lab 6, adapted to take `asker`.
#   - def triage_one_safe(line, asker) -> Triage
#   - def triage_batch(lines, asker, max_workers=4) -> list[Triage]
#   - def generate_rule(findings, asker, fmt="sigma") -> str
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# GIVEN: file input / output helpers
# ---------------------------------------------------------------------------
def read_log_lines(path, limit: int = 200):
    with open(path, encoding="utf-8", errors="ignore") as f:
        return [ln.strip() for ln in f if ln.strip()][:limit]


def write_csv(results, path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["line", "label", "severity", "reason"])
        for r in results:
            writer.writerow([r.line, r.label.value, r.severity, r.reason])


def write_json(results, path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(
            [{"line": r.line, "label": r.label.value, "severity": r.severity, "reason": r.reason}
             for r in results],
            f, indent=2,
        )


# ---------------------------------------------------------------------------
# GIVEN: connect to the model server (key comes from the environment)
# ---------------------------------------------------------------------------
def make_asker(base_url=None, api_key=None, model=None):
    from openai import OpenAI  # imported here so the module imports without openai

    base_url = base_url or os.environ.get("QWEN_BASE_URL")
    api_key = api_key or os.environ.get("QWEN_API_KEY")
    if not base_url or not api_key:
        raise SystemExit("Set QWEN_BASE_URL and QWEN_API_KEY (or pass --base-url and --api-key).")
    client = OpenAI(base_url=base_url, api_key=api_key)
    model = model or client.models.list().data[0].id

    def asker(prompt, temperature=0.2, retries=2):
        for attempt in range(retries + 1):
            try:
                resp = client.chat.completions.create(
                    model=model,
                    messages=[{"role": "user", "content": prompt}],
                    temperature=temperature,
                )
                return resp.choices[0].message.content
            except Exception:
                if attempt == retries:
                    raise
                time.sleep(1.5 * (attempt + 1))

    return asker, model


# ---------------------------------------------------------------------------
# TODO 4: build the command-line interface.
#   Use argparse. Add at least:
#     --input/-i (required), --output/-o, --json, --limit, --max-workers,
#     --rule {none,sigma,iptables,regex}, --rule-out
#   In main(): make the asker, read the lines, run triage_batch, print a
#   Counter summary, write the CSV (and JSON), and write a rule if requested.
#   Keep the `asker=None` parameter so tests can inject a fake model.
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="logtriage", description="AI-powered security log triage.")
    p.add_argument("--input", "-i", required=True, help="path to the log file")
    # TODO: add the rest of the arguments described above.
    return p


def main(argv=None, asker=None) -> int:
    args = build_parser().parse_args(argv)
    if asker is None:
        asker, model = make_asker()
        print(f"Connected. Model: {model}")
    # TODO: read the lines, run the batch, print a summary, write outputs.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
