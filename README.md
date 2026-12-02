# LogLens — Python Security Log Analyzer

LogLens parses Apache Common/Combined access logs and flags common security and service signals. The same dependency-free Python analyzer powers both the command-line project and the live browser demo (through Pyodide/WebAssembly).

## Features

- Parse Apache access log lines with timestamp, method, path, status, and response size
- Detect repeated 401/403 authentication failures, suspicious path probes, endpoint enumeration, high request volume, and elevated 5xx rates
- Report malformed lines instead of silently dropping them
- Export a structured JSON report
- Run the analyzer in a terminal or in-browser with Pyodide; browser inputs stay local

## Run from a terminal

```bash
python analyzer.py sample_access.log
python analyzer.py sample_access.log --json
```

The analyzer uses only the Python standard library. Supply an Apache Common or Combined Log Format file. The sample file contains anonymized example addresses from documentation-only ranges.

## Live demo

The GitHub Pages dashboard loads `analyzer.py` and executes it in a WebAssembly Python runtime. The first analysis downloads the Python runtime from jsDelivr; subsequent analyses run in the page. No access-log contents are sent to a server.

## Detection limits

These are transparent sample triage rules, not a production IDS. Thresholds operate on the supplied file as a whole (they are not a time-window correlation engine), and findings should be reviewed in context before action.
