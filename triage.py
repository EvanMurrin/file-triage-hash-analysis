#!/usr/bin/env python3
"""File Triage & Hash Analysis tool (COMP H2702, Scenario C).

Inventories a folder of safe sample files, calculates SHA-256 hashes,
compares them with a reference CSV, groups duplicate content and writes
a triage report (TXT, CSV and JSON) plus console output.

Usage:
    python triage.py                      # analyses ./samples
    python triage.py path/to/folder       # analyses another safe folder
    python triage.py samples --reference my_hashes.csv --output-dir results
"""

import argparse
import csv
import hashlib
import json
import os
import sys
from datetime import datetime

CHUNK_SIZE = 64 * 1024            # read files in 64 KB blocks (memory safe)
SHA256_HEX_LENGTH = 64
HEX_DIGITS = set("0123456789abcdef")
DEFAULT_REFERENCE_NAME = "hashes_reference.csv"
SKIP_NAMES = {"readme.txt", DEFAULT_REFERENCE_NAME}   # supplied non-sample files

STATUS_KNOWN = "KNOWN/REFERENCE MATCH"
STATUS_UNKNOWN = "UNKNOWN"
STATUS_ERROR = "ERROR"


# --------------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------------
def is_valid_sha256(value):
    """Return True if value looks like a SHA-256 hex digest."""
    value = value.strip().lower()
    return len(value) == SHA256_HEX_LENGTH and set(value) <= HEX_DIGITS


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------
def load_reference(path):
    """Load the reference CSV.

    The column layout is not assumed: for each row we look for the cell
    that is a valid SHA-256 value and treat the remaining cells as the
    description. Invalid rows are skipped and reported as warnings.

    Returns (reference_dict, warnings) where reference_dict maps
    lowercase hash -> description.
    """
    reference = {}
    warnings = []
    try:
        with open(path, newline="", encoding="utf-8-sig") as handle:
            for line_no, row in enumerate(csv.reader(handle), start=1):
                if not row or not any(cell.strip() for cell in row):
                    continue                                  # blank line
                hash_cells = [c.strip().lower() for c in row if is_valid_sha256(c)]
                if not hash_cells:
                    if line_no > 1:                           # line 1 is usually a header
                        warnings.append(f"{path} line {line_no}: no valid SHA-256 value, row skipped")
                    continue
                description = " | ".join(c.strip() for c in row
                                         if c.strip() and not is_valid_sha256(c))
                reference[hash_cells[0]] = description or "(no description)"
    except FileNotFoundError:
        warnings.append(f"Reference file not found: {path} - all files will be UNKNOWN")
    except (OSError, UnicodeDecodeError, csv.Error) as err:
        warnings.append(f"Could not read reference file {path}: {err} - all files will be UNKNOWN")
    return reference, warnings


def list_sample_files(folder):
    """Return a sorted list of regular files in folder (non-recursive)."""
    names = []
    for name in sorted(os.listdir(folder)):
        full = os.path.join(folder, name)
        if os.path.isfile(full) and name.lower() not in SKIP_NAMES:
            names.append(full)
    return names


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------
def hash_file(path):
    """Return the SHA-256 hex digest of a file. May raise OSError."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def describe_file(path):
    """Collect metadata and hash for one file. Never raises for I/O errors."""
    record = {
        "filename": os.path.basename(path),
        "extension": os.path.splitext(path)[1].lower() or "(none)",
        "size_bytes": None,
        "last_modified": None,
        "sha256": None,
        "error": None,
    }
    try:
        info = os.stat(path)
        record["size_bytes"] = info.st_size
        record["last_modified"] = datetime.fromtimestamp(info.st_mtime).isoformat(timespec="seconds")
        record["sha256"] = hash_file(path)
    except OSError as err:
        record["error"] = f"{type(err).__name__}: {err.strerror or err}"
    return record


def classify(record, reference):
    """Set record['status'] and record['reference_note'] from the reference list."""
    if record["error"]:
        record["status"] = STATUS_ERROR
        record["reference_note"] = ""
    elif record["sha256"] in reference:
        record["status"] = STATUS_KNOWN
        record["reference_note"] = reference[record["sha256"]]
    else:
        record["status"] = STATUS_UNKNOWN
        record["reference_note"] = ""
    return record


def find_duplicates(records):
    """Group filenames by hash; return only groups with 2+ files."""
    groups = {}
    for record in records:
        if record["sha256"]:
            groups.setdefault(record["sha256"], []).append(record["filename"])
    return {h: names for h, names in groups.items() if len(names) > 1}


def calculate_priority(record, duplicates):
    """Simple analyst priority: what should be looked at first?"""
    if record["status"] == STATUS_ERROR:
        return "CHECK ACCESS"
    if record["status"] == STATUS_UNKNOWN and record["sha256"] in duplicates:
        return "REVIEW (unknown, duplicated)"
    if record["status"] == STATUS_UNKNOWN:
        return "REVIEW (unknown)"
    return "LOW (reference match)"


def analyse_folder(folder, reference):
    """Run the full analysis and return a results dictionary."""
    records = [classify(describe_file(p), reference) for p in list_sample_files(folder)]
    duplicates = find_duplicates(records)
    for record in records:
        record["duplicate_group"] = duplicates.get(record["sha256"], []) if record["sha256"] else []
        record["priority"] = calculate_priority(record, duplicates)
    return {"records": records, "duplicates": duplicates}


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------
LIMITATIONS = [
    "A hash match proves the file content is byte-for-byte identical to a reference sample; "
    "it does not explain what the file does.",
    "A hash MISMATCH does not mean a file is safe - changing one byte changes the hash, "
    "so modified variants of known files appear as UNKNOWN.",
    "The reference list is only as trustworthy as its source; it can be incomplete or wrong.",
    "Identical hashes under different filenames show renamed/copied content, "
    "which can be benign (backups) or evasion (renaming).",
    "SHA-256 is collision-resistant, so a match is strong evidence of identical content, "
    "but hashing alone cannot assess behaviour, intent or context.",
]


def build_text_report(folder, results, warnings):
    """Return the human-readable report as a string."""
    records, duplicates = results["records"], results["duplicates"]
    known = sum(1 for r in records if r["status"] == STATUS_KNOWN)
    unknown = sum(1 for r in records if r["status"] == STATUS_UNKNOWN)
    errors = sum(1 for r in records if r["status"] == STATUS_ERROR)

    lines = ["FILE TRIAGE REPORT", "=" * 60,
             f"Folder analysed : {folder}",
             f"Generated       : {datetime.now().isoformat(timespec='seconds')}",
             f"Files processed : {len(records)}",
             f"Known matches   : {known}",
             f"Unknown         : {unknown}",
             f"Errors          : {errors}",
             f"Duplicate groups: {len(duplicates)}", ""]
    if warnings:
        lines.append("WARNINGS")
        lines += [f"  - {w}" for w in warnings]
        lines.append("")
    lines.append("FILES (analyst priority order)")
    lines.append("-" * 60)
    order = sorted(records, key=lambda r: (r["priority"].startswith("LOW"), r["filename"]))
    for r in order:
        lines += [f"{r['filename']}",
                  f"  extension : {r['extension']}   size: {r['size_bytes']} bytes",
                  f"  modified  : {r['last_modified']}",
                  f"  sha256    : {r['sha256']}",
                  f"  status    : {r['status']}" + (f"  ({r['reference_note']})" if r["reference_note"] else ""),
                  f"  priority  : {r['priority']}"]
        if r["error"]:
            lines.append(f"  error     : {r['error']}")
        lines.append("")
    lines.append("DUPLICATE CONTENT (same SHA-256, different filenames)")
    lines.append("-" * 60)
    if duplicates:
        for digest, names in duplicates.items():
            lines.append(f"  {digest[:16]}...  ->  {', '.join(names)}")
    else:
        lines.append("  None found.")
    lines += ["", "INTERPRETATION & LIMITATIONS", "-" * 60]
    lines += [f"  * {text}" for text in LIMITATIONS]
    return "\n".join(lines) + "\n"


def write_csv(path, records):
    fields = ["filename", "extension", "size_bytes", "last_modified", "sha256",
              "status", "reference_note", "priority", "duplicate_group", "error"]
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for r in records:
            row = dict(r)
            row["duplicate_group"] = ";".join(r["duplicate_group"])
            writer.writerow(row)


def generate_report(folder, results, warnings, output_dir):
    """Write TXT, CSV and JSON reports; return (text, list_of_paths)."""
    os.makedirs(output_dir, exist_ok=True)
    text = build_text_report(folder, results, warnings)
    paths = {"txt": os.path.join(output_dir, "triage_report.txt"),
             "csv": os.path.join(output_dir, "triage_report.csv"),
             "json": os.path.join(output_dir, "triage_report.json")}
    with open(paths["txt"], "w", encoding="utf-8") as handle:
        handle.write(text)
    write_csv(paths["csv"], results["records"])
    with open(paths["json"], "w", encoding="utf-8") as handle:
        json.dump({"folder": folder, "warnings": warnings, **results}, handle, indent=2)
    return text, list(paths.values())


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------
def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Safe file triage and SHA-256 hash analysis.")
    parser.add_argument("folder", nargs="?", default="samples",
                        help="folder of safe sample files (default: samples)")
    parser.add_argument("--reference", help=f"reference CSV (default: <folder>/{DEFAULT_REFERENCE_NAME})")
    parser.add_argument("--output-dir", default="output", help="where reports are saved (default: output)")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if not os.path.isdir(args.folder):
        print(f"Error: folder not found: {args.folder}", file=sys.stderr)
        return 1
    reference_path = args.reference or os.path.join(args.folder, DEFAULT_REFERENCE_NAME)
    reference, warnings = load_reference(reference_path)
    try:
        results = analyse_folder(args.folder, reference)
    except OSError as err:
        print(f"Error: cannot read folder {args.folder}: {err}", file=sys.stderr)
        return 1
    try:
        text, paths = generate_report(args.folder, results, warnings, args.output_dir)
    except OSError as err:
        print(f"Error: cannot write reports to {args.output_dir}: {err}", file=sys.stderr)
        return 1
    print(text)
    print("Reports saved:", ", ".join(paths))
    return 0


if __name__ == "__main__":
    sys.exit(main())
