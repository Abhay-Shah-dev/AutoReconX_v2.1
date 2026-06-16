# AutoReconX v2.1 — Web Intelligence Scanner

Modular Python CLI for **authorized** web reconnaissance.

### What's new
- **Structured reports** saved to disk in 3 formats per scan:
  - `report.txt`  – clean human-readable text
  - `report.html` – pretty browser report (dark theme)
  - `report.json` – raw machine-readable data
- **Plain-English explanations** for every finding.
- **One-click download zip** – every run is automatically bundled into a
  single `<domain>_<timestamp>.zip` containing all three reports.
- **`--open` flag** – auto-opens the HTML report in your default browser
  the moment the scan finishes (true one-click experience).

## Install
```bash
pip install -r requirements.txt
# Optional:
sudo apt install nmap
pip install sublist3r
```

## Usage
```bash
python3 main.py                          # interactive
python3 main.py example.com              # one scan, then prompt for next
python3 main.py example.com --open       # also auto-open HTML in browser
python3 main.py example.com --no-zip     # disable the bundled zip
```

After each scan you'll see:
```
✓ Report saved:
   TXT    reports/example.com_20260616_141501/report.txt
   HTML   reports/example.com_20260616_141501/report.html
   JSON   reports/example.com_20260616_141501/report.json
   ZIP ⬇  reports/example.com_20260616_141501/example.com_20260616_141501.zip

One-click download: open the file above to share/download the full run.
```

The **ZIP** file is your single-click bundle — grab that one file and the
entire run (text + HTML + JSON) goes with it.

## Flags
| Flag | Purpose |
|------|---------|
| `--open` | Auto-open HTML report in browser after scan |
| `--no-zip` | Skip creating the bundle zip |
| `--quick` | Top-100 ports + smaller subdomain wordlist |
| `--no-ports` | Skip port scan |
| `--no-subs` | Skip subdomain enumeration |
| `--no-sublist3r` | Force wordlist brute-force |
| `-t / --threads N` | Worker threads (default 50) |
| `--timeout N` | HTTP timeout seconds (default 10) |

## ⚠ Ethics
**Authorized use only.** Scan only systems you own or have explicit
written permission to test.
