#!/usr/bin/env python3
"""
Shrink the big report.csv produced by find_secret.py into a short, readable summary.

  python analyze_report.py report.csv
  python analyze_report.py report.csv -o summary.csv --max-list 15

Writes:
  <name>_summary.csv           one row per UNIQUE leak (repo + file), worst first
  <name>_exposed_branches.csv  only branches whose LATEST code still has the secret,
                               one row per unique repo + branch + file

Why the big report is big: an old commit is usually contained in almost every branch,
and several input rows often point to the same repo/file. This script merges all that.

Requires Python 3.8+, no extra packages. Works on Windows.
"""
import argparse
import csv
import os
import re
import sys
from collections import OrderedDict, defaultdict

DEFAULT_BRANCHES = ["main", "master", "develop", "development", "dev"]
MAX_CELL = 2000          # keep every cell well under Excel's limit
SEVERITY = {"EXPOSED": 0, "HISTORY ONLY": 1, "CHECK SECRET": 2, "ERROR": 3}


# ---------------------------------------------------------------- reading
def raise_field_limit():
    """Allow huge cells (old reports can hold very long ref lists).
    sys.maxsize overflows a C long on Windows, so step down until accepted."""
    limit = sys.maxsize
    while True:
        try:
            csv.field_size_limit(limit)
            return
        except OverflowError:
            limit //= 10


raise_field_limit()


def open_csv(path):
    for enc in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            with open(path, newline="", encoding=enc) as f:
                return list(csv.reader(f))
        except UnicodeDecodeError:
            continue
    sys.exit(f"Cannot read {path}")


def clean(v):
    """Remove line breaks / stray whitespace that make rows look broken in Excel."""
    return re.sub(r"\s+", " ", (v or "").replace("\x00", "")).strip()


def load_rows(path):
    raw = open_csv(path)
    if not raw:
        sys.exit("Report is empty.")
    header = [clean(h).lower() for h in raw[0]]
    need = {"repo", "commit", "scan_status", "branch"}
    if not need.issubset(header):
        sys.exit(f"This doesn't look like a find_secret.py report (missing {need - set(header)}).")
    rows, broken = [], 0
    for r in raw[1:]:
        if not any(c.strip() for c in r):
            continue
        if len(r) != len(header):
            # a field with an embedded line break / extra comma: keep what lines up
            broken += 1
            if len(r) < 5:
                continue
            r = (r + [""] * len(header))[:len(header)]
        d = {h: clean(v) for h, v in zip(header, r)}
        if not d["repo"] or not re.fullmatch(r"[0-9a-fA-F]{7,40}", d["commit"] or ""):
            broken += 1
            continue
        rows.append(d)
    return rows, broken


# ---------------------------------------------------------------- helpers
def short_branch(name):
    return re.sub(r"^(origin|upstream)/", "", name)


def file_of(loc):
    """'path/app.env:12 [TOKEN=SECR****]' or 'path/app.env:12' -> 'path/app.env'"""
    loc = loc.split(" [", 1)[0].strip()
    return re.sub(r":\d+$", "", loc)


def split_list(v):
    return [x.strip() for x in (v or "").split(";") if x.strip()]


def capped(items, limit):
    items = list(OrderedDict.fromkeys(i for i in items if i))
    text = "; ".join(items[:limit])
    if len(items) > limit:
        text += f"; ... +{len(items) - limit} more"
    return text[:MAX_CELL]


def is_default(branch, defaults):
    return short_branch(branch).lower() in defaults


# ---------------------------------------------------------------- analysis
def analyse(rows, defaults, max_list):
    # 1) group report rows into findings: one per (repo, commit, files-in-commit)
    findings = OrderedDict()
    for d in rows:
        files = sorted({file_of(x) for x in split_list(d.get("files_in_flagged_commit"))
                        if x != "NOT FOUND"})
        key = (d["repo"].lower(), d["commit"].lower())
        f = findings.setdefault(key, {
            "repo": d["repo"], "commit": d["commit"], "files": set(files),
            "status": d.get("scan_status", ""), "error": d.get("error", ""),
            "input_rows": set(), "branches": {}, "tags": set(), "other_refs": set()})
        f["files"].update(files)
        f["input_rows"].add(d.get("row", ""))
        f["tags"].update(split_list(d.get("tags_containing_commit")))
        f["other_refs"].update(split_list(d.get("other_refs_containing_commit")))
        b = d.get("branch", "")
        if b and not b.startswith("("):
            br = f["branches"].setdefault(short_branch(b), {
                "exposed": False, "locations": set(), "removed_in": ""})
            if d.get("secret_in_latest_state", "").upper() == "YES":
                br["exposed"] = True
                br["locations"].update(split_list(d.get("latest_state_locations")))
            elif d.get("last_change_type") == "removed":
                br["removed_in"] = " ".join(x for x in (
                    d.get("last_change_commit"), d.get("last_change_date"),
                    d.get("last_change_message")) if x)

    # 2) merge findings that are the same leak: same repo + same file(s)
    leaks = OrderedDict()
    for f in findings.values():
        if f["status"] == "ERROR":
            key = (f["repo"].lower(), "ERROR", f["error"].lower())
        elif not f["files"]:
            key = (f["repo"].lower(), "NOFILE", f["commit"].lower())
        else:
            key = (f["repo"].lower(), tuple(sorted(f["files"])))
        L = leaks.setdefault(key, {
            "repo": f["repo"], "files": set(), "commits": [], "input_rows": set(),
            "branches": {}, "tags": set(), "other_refs": set(), "errors": set(),
            "statuses": set()})
        L["files"].update(f["files"])
        L["commits"].append(f["commit"][:12])
        L["input_rows"].update(f["input_rows"])
        L["tags"].update(f["tags"])
        L["other_refs"].update(f["other_refs"])
        L["statuses"].add(f["status"])
        if f["error"] and f["status"] != "OK":
            L["errors"].add(f["error"])
        for name, br in f["branches"].items():
            m = L["branches"].setdefault(name, {"exposed": False, "locations": set(),
                                                "removed_in": ""})
            m["exposed"] |= br["exposed"]
            m["locations"] |= br["locations"]
            m["removed_in"] = m["removed_in"] or br["removed_in"]

    # 3) build summary rows + exposed-branch rows
    summary, exposed_rows = [], []
    for L in leaks.values():
        exposed = sorted(n for n, b in L["branches"].items() if b["exposed"])
        # list default branches first
        exposed.sort(key=lambda n: (not is_default(n, defaults), n))
        if "ERROR" in L["statuses"]:
            status = "ERROR"
        elif exposed:
            status = "EXPOSED"
        elif "CHECK SECRET" in L["statuses"] and not L["files"]:
            status = "CHECK SECRET"
        else:
            status = "HISTORY ONLY"
        default_exposed = [n for n in exposed if is_default(n, defaults)]
        locations = sorted({loc for n in exposed for loc in L["branches"][n]["locations"]})
        removed = sorted({b["removed_in"] for b in L["branches"].values() if b["removed_in"]})
        action = {
            "EXPOSED": "Rotate credential + remove from listed branches",
            "HISTORY ONLY": "Rotate credential, close alert as Revoked",
            "CHECK SECRET": "Secret not matched - verify partial secret / commit",
            "ERROR": "Fix scan error and re-run",
        }[status]
        summary.append({
            "repo": L["repo"],
            "status": status,
            "action": action,
            "files": capped(sorted(L["files"]), max_list),
            "default_branch_exposed": ", ".join(default_exposed) if default_exposed else
                                      ("no" if status in ("EXPOSED", "HISTORY ONLY") else ""),
            "branches_exposed_count": len(exposed),
            "branches_with_history_count": len(L["branches"]),
            "exposed_branches": capped(exposed, max_list),
            "exposed_locations": capped(locations, max_list),
            "removed_in": capped(removed, 5),
            "flagged_commits": capped(L["commits"], max_list),
            "input_rows": capped(sorted(L["input_rows"], key=lambda x: int(x) if x.isdigit() else 0),
                                 max_list),
            "tags": capped(sorted(L["tags"]), max_list),
            "pull_request_refs": len(L["other_refs"]),
            "error": capped(sorted(L["errors"]), 3),
        })
        for n in exposed:
            files_here = sorted({file_of(l) for l in L["branches"][n]["locations"]}) or [""]
            for fl in files_here:
                exposed_rows.append({
                    "repo": L["repo"], "branch": n,
                    "default_branch": "yes" if is_default(n, defaults) else "",
                    "file": fl,
                    "locations": capped(sorted(l for l in L["branches"][n]["locations"]
                                               if file_of(l) == fl), max_list),
                })

    summary.sort(key=lambda s: (SEVERITY[s["status"]], s["default_branch_exposed"] in ("", "no"),
                                -s["branches_exposed_count"], s["repo"].lower()))
    # unique repo + branch + file
    seen, uniq = set(), []
    for r in sorted(exposed_rows, key=lambda r: (r["repo"].lower(), r["default_branch"] != "yes",
                                                 r["branch"], r["file"])):
        k = (r["repo"].lower(), r["branch"], r["file"])
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return summary, uniq, len(findings)


def write_csv(path, rows, cols):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=cols, quoting=csv.QUOTE_MINIMAL)
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser(description="Summarise a find_secret.py report.")
    ap.add_argument("report_csv")
    ap.add_argument("-o", "--output", help="Summary CSV path (default <report>_summary.csv)")
    ap.add_argument("--max-list", type=int, default=20,
                    help="Max items listed in one cell before '... +N more' (default 20)")
    ap.add_argument("--default-branches", default=",".join(DEFAULT_BRANCHES),
                    help=f"Branches treated as main lines (default {','.join(DEFAULT_BRANCHES)})")
    args = ap.parse_args()

    rows, broken = load_rows(args.report_csv)
    defaults = {b.strip().lower() for b in args.default_branches.split(",") if b.strip()}
    summary, exposed, n_findings = analyse(rows, defaults, args.max_list)

    base = os.path.splitext(args.output or args.report_csv)[0]
    base = re.sub(r"_summary$", "", base)
    sum_path = args.output or base + "_summary.csv"
    exp_path = base + "_exposed_branches.csv"
    write_csv(sum_path, summary, list(summary[0].keys()) if summary else ["repo"])
    write_csv(exp_path, exposed, ["repo", "branch", "default_branch", "file", "locations"])

    count = lambda s: sum(1 for x in summary if x["status"] == s)
    print(f"Read {len(rows)} report rows ({broken} broken/abrupt rows repaired or skipped)")
    print(f"  -> {n_findings} findings (repo + commit) -> {len(summary)} unique leaks (repo + file)\n")
    print(f"  EXPOSED in latest code : {count('EXPOSED')}"
          f"   (on a default branch: {sum(1 for x in summary if x['status'] == 'EXPOSED' and x['default_branch_exposed'] not in ('', 'no'))})")
    print(f"  History only           : {count('HISTORY ONLY')}")
    print(f"  Check secret           : {count('CHECK SECRET')}")
    print(f"  Errors                 : {count('ERROR')}")
    print(f"  Exposed branch/file pairs: {len(exposed)}\n")
    print(f"Summary          -> {sum_path}")
    print(f"Exposed branches -> {exp_path}")


if __name__ == "__main__":
    main()
