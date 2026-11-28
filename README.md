# File Triage & Hash Analysis (COMP H2702 – Scenario C)

A safe file-triage tool for security analysts. It inventories a folder of sample files,
calculates SHA-256 hashes, compares them with a reference list, detects duplicate content
under different filenames, and saves a triage report (TXT, CSV, JSON).

> All sample files are safe teaching data. No malware is used, and files are never executed or uploaded.

## Security problem
Analysts often receive many files and need a fast, repeatable first pass: *which files match
something we already know, which are unknown, and which are copies of each other?*
Hashing gives a reliable identity for file content. The tool turns that into a prioritised report.

## Requirements
- Python 3.8+
- No third-party packages (see `requirements.txt`)

## Project layout
```
triage.py            main program
tests/test_triage.py unit tests
samples/             PUT THE SUPPLIED SAMPLE FILES AND hashes_reference.csv HERE
samples_demo/        small self-made safe demo files (for testing only)
output/              generated reports (git-ignored)
```

## Setup
1. Clone the repository.
2. Copy the five supplied sample files and `hashes_reference.csv` into `samples/`.

## Run
```bash
python triage.py                                  # analyses ./samples
python triage.py path/to/other/safe/folder        # analyse a different folder
python triage.py samples --reference refs.csv --output-dir results
python -m unittest discover tests                 # run the tests
```

## Input files
| File | Purpose |
|------|---------|
| sample files (`.txt`, `.bin`) | files to triage |
| `hashes_reference.csv` | reference SHA-256 values; the tool finds the hash column automatically and skips invalid rows |

## Output
- Console summary
- `output/triage_report.txt`, `triage_report.csv`, `triage_report.json`

For each file: name, extension, size, last-modified time, SHA-256, status
(`KNOWN/REFERENCE MATCH` or `UNKNOWN`), and an analyst priority. Duplicate groups are listed separately.

## Interpreting results
- **Reference match**: content is identical to a known sample. It says nothing about behaviour.
- **UNKNOWN**: not in the list. This does **not** mean safe – any modified variant gets a new hash.
- **Duplicates**: same content under different names (copies, renames or possible evasion).

## Error handling
Missing or unreadable files, missing/invalid reference file or rows, bad folder paths and
unwritable output folders produce clear messages and do not crash the run.

## Limitations / future work
Hash matching cannot detect modified variants or explain behaviour. Possible extension:
VirusTotal hash-only lookup with the API key in an environment variable (never committed).

## Security notes
No API keys, passwords or unsafe files are stored in this repository.
