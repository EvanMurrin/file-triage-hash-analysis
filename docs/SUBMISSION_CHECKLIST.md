# Submission plan (COMP H2702 – Scenario C)

Marks: Technical 50 · Cybersecurity analysis 20 · Report 15 · Documentation & video 15.
**Missing/inaccessible GitHub repo or video = 0 overall.**

## Do first
- [ ] Unzip the official student package; copy the 5 samples + `hashes_reference.csv` into `samples/`
- [ ] Read its README.txt and check the CSV columns; run `python triage.py` and confirm results make sense
- [ ] Read every function in `triage.py` until you can explain it (individual work – you will be asked)
- [ ] Create a public GitHub repo, push, and open it in a private window to confirm it is visible

## Build-up ideas (only if integrated and tested)
- [ ] Extension-vs-content mismatch check (e.g. `.txt` containing binary bytes)
- [ ] File entropy as a triage hint
- [ ] VirusTotal hash-only lookup (API key in env var, never committed, handle 404/429/timeouts)
- [ ] More tests for each new feature

## Report outline (one PDF)
Cover: name, student number, scenario, GitHub link, video link
1. Problem understanding & design – problem, objective, inputs, assumptions
2. Core functionality – how to run + **your own workflow diagram** (folder → list files → hash → load reference → classify → duplicates → report)
3. Scripting techniques – function responsibilities (`load_reference`, `hash_file`, `describe_file`, `classify`, `find_duplicates`, `generate_report`, `main`), dicts/lists/sets, `hashlib`, `argparse`, `csv`, `json`; no pasted source
4. Cybersecurity analysis – what a match does / doesn't prove, UNKNOWN ≠ safe, duplicate-name evasion, false positives/negatives
5. Error handling – missing file, unreadable file, bad CSV row, missing reference, bad folder, unwritable output
6. Output quality – screenshots with captions
7. Documentation & video – README summary, video link

## Video (~5 min)
- 0:00 scenario + problem · 0:45 show input files & workflow · 1:45 run tool · 3:30 explain output meaning · 4:30 show one error case (e.g. delete the reference CSV) + one limitation
- Host on TU Dublin OneDrive, "People in TU Dublin"; no secrets on screen

## Before submitting
- [ ] Both links re-checked in incognito **after** exporting the PDF
- [ ] No API keys / unsafe files in the repo
