#!/usr/bin/env python3
"""Generate a realistic SARIF (Trivy-style) security scan report padded to a target size.

Usage: generate-sarif.py [size_in_mb]   (writes <size>mb.sarif in the current directory)

Unlike a naive generator that repeats a tiny handful of identical result entries (which
makes the file an outlier for stressing zstd compression - highly repetitive data
compresses far faster than a real scan's output), this generates many distinct
package/CVE/version/location combinations so the compression step sees realistic entropy.

Every result points at one of MAX_RULES rule definitions, as a real scan does (the same CVE
shows up in many places). Security Center takes a finding's severity from its rule, so a result
without a rule is stored as UNKNOWN and hidden from the issues list. Findings are unique by
(ruleId, file, line), which this generator guarantees: the line number is never reused for a rule.
"""
import json
import os
import sys

SIZE = int(sys.argv[1]) if len(sys.argv) > 1 else 50 # 50MB default
TARGET_SIZE = SIZE * 1024 * 1024
OUTPUT_PATH = f"{SIZE}mb.sarif"

# A deliberately varied pool of realistic-looking package/file combinations. Combined
# with severities and CVE years below, this gives a large space of distinct result
# entries before anything repeats - much closer to a real multi-ecosystem vulnerability
# scan's output entropy than a 2-template repeat.
PACKAGES = [
    ("golang.org/x/net", "go.sum"), ("golang.org/x/crypto", "go.sum"),
    ("lodash", "package-lock.json"), ("axios", "package-lock.json"),
    ("requests", "requirements.txt"), ("urllib3", "requirements.txt"),
    ("log4j-core", "pom.xml"), ("jackson-databind", "pom.xml"),
    ("openssl", "Dockerfile"), ("gnutls", "Dockerfile"),
    ("busybox", "Dockerfile"), ("curl", "Dockerfile"),
    ("django", "requirements.txt"), ("flask", "requirements.txt"),
    ("express", "package-lock.json"), ("react-dom", "package-lock.json"),
]
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
CVE_YEARS = [2021, 2022, 2023, 2024]
MAX_RULES = 500  # distinct rule definitions; results cycle through them
# security-severity is what asset-service maps to a severity (>=9 very high, >=7 high, >=4 medium, >0 low).
SECURITY_SEVERITY = {"CRITICAL": 9.8, "HIGH": 8.1, "MEDIUM": 5.3, "LOW": 2.1}


def rule_id(i):
    year = CVE_YEARS[i % len(CVE_YEARS)]
    return f"CVE-{year}-{10000 + i}"


def rule_severity(r):
    return SEVERITIES[r % len(SEVERITIES)]


def make_result(i):
    # Result i belongs to rule r; j counts how many results the rule already has. The line number
    # is 1 + j, so (rule, file, line) is unique for every result and no finding is merged.
    r = i % MAX_RULES
    j = i // MAX_RULES
    pkg, location = PACKAGES[r % len(PACKAGES)]
    severity = rule_severity(r)
    rid = rule_id(r)
    installed = f"{1 + i % 9}.{i % 20}.{i % 7}"
    fixed = f"{1 + i % 9}.{i % 20}.{(i % 7) + 1}"
    return {
        "ruleId": rid,
        "ruleIndex": r,
        "level": "error" if severity in ("CRITICAL", "HIGH") else "warning",
        "message": {
            "text": (
                f"Package: {pkg}\nInstalled Version: {installed}\nFixed Version: {fixed}\n"
                f"Vulnerability: {rid} ({severity})"
            )
        },
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": location}, "region": {"startLine": 1 + j}}}
        ],
    }


def make_rule(i):
    pkg, _ = PACKAGES[i % len(PACKAGES)]
    rid = rule_id(i)
    severity = rule_severity(i)
    return {
        "id": rid,
        "name": f"{pkg}-vulnerability-{i}",
        "shortDescription": {"text": f"Vulnerability in {pkg}"},
        "fullDescription": {"text": f"A security vulnerability was found in {pkg} ({rid})."},
        "defaultConfiguration": {"level": "error" if severity in ("CRITICAL", "HIGH") else "warning"},
        "properties": {
            "precision": "high",
            "severity": severity,
            "security-severity": SECURITY_SEVERITY[severity],
        },
    }


def build_report(results, num_rules):
    rules = [make_rule(i) for i in range(num_rules)]
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "trivy",
                        "version": "0.50.0",
                        "informationUri": "https://github.com/aquasecurity/trivy",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


# Grow the results list one entry at a time (each entry is already distinct - see
# make_result; the rules are only the first MAX_RULES, which results cycle through), tracking serialized size incrementally instead of re-serializing the
# whole growing list on every check - the latter is O(n^2) and gets painfully slow for
# large targets (tens of seconds to minutes for a 48-99MB file). json.dumps's default
# list/dict separators are ", " and ": " (comma/colon + space), not bare "," - the
# accounting below matches that exactly so the estimate stays accurate as it grows.
results = []
i = 0
num_rules = 0
running_len = len(json.dumps(build_report([], 0)))  # baseline: wrapper + empty arrays
SAFETY_MARGIN = 8192

while running_len < TARGET_SIZE - SAFETY_MARGIN:
    entry = make_result(i)
    results.append(entry)
    running_len += len(json.dumps(entry)) + 2  # ", " separator
    if i < MAX_RULES:
        running_len += len(json.dumps(make_rule(i))) + 2
    i += 1

num_rules = min(len(results), MAX_RULES)

# Trim/pad to hit the target more precisely, continuing to track length incrementally
# (not via repeated full re-serialization) so this stays fast even this close to target.
while running_len > TARGET_SIZE and results:
    removed = results.pop()
    running_len -= len(json.dumps(removed)) + 2
while running_len < TARGET_SIZE - 200:
    entry = make_result(len(results))
    results.append(entry)
    running_len += len(json.dumps(entry)) + 2


report = build_report(results, num_rules)

# Final exact-size nudge: extend the last message with repeated real sentences rather
# than a run of a single repeated character, so the padding stays realistically
# compressible instead of trivially so.
current_len = len(json.dumps(report))
pad_needed = max(0, TARGET_SIZE - current_len)
if pad_needed > 0:
    filler_sentence = (
        " Additional advisory notes: see vendor changelog for remediation details "
        "and affected transitive dependency graph."
    )
    text = report["runs"][0]["results"][-1]["message"]["text"]
    text += filler_sentence * (pad_needed // len(filler_sentence) + 1)
    report["runs"][0]["results"][-1]["message"]["text"] = text
    overshoot = len(json.dumps(report)) - TARGET_SIZE
    if overshoot > 0:
        report["runs"][0]["results"][-1]["message"]["text"] = text[: len(text) - overshoot]

output_dir = os.path.dirname(OUTPUT_PATH)
if output_dir:
    os.makedirs(output_dir, exist_ok=True)

with open(OUTPUT_PATH, "w") as f:
    json.dump(report, f)

print("wrote", os.path.getsize(OUTPUT_PATH), "bytes to", OUTPUT_PATH, "with", len(results), "results and", num_rules, "distinct rules")
