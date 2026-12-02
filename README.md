# LogLens — Python Security Log Analyzer

LogLens parses Apache Common/Combined access logs and flags common security and service signals. The same dependency-free Python analyzer powers both the command-line project and the browser demo (through Pyodide/WebAssembly).

## Features

- Parse Apache access log lines with timestamp, method, path, status, and response size
- Detect repeated 401/403 authentication failures, suspicious path probes, endpoint enumeration, high request volume, and elevated 5xx rates
- Report malformed lines instead of silently dropping them
- Export a structured JSON report
- Run from a terminal, in the browser, or serve the dashboard with Docker

## Run from a terminal

```bash
python analyzer.py sample_access.log
python analyzer.py sample_access.log --json
```

The analyzer uses only the Python standard library. Supply an Apache Common or Combined Log Format file. The sample file contains anonymized example addresses from documentation-only ranges.

## Run with Docker

Start the dashboard with Docker Compose:

```bash
docker compose up --build
```

Open [http://localhost:8080](http://localhost:8080). Press `Ctrl+C` to stop, then use `docker compose down` to remove the container.

Or build and run it directly:

```bash
docker build -t loglens .
docker run --rm -p 8080:8000 loglens
```

The container serves the static dashboard as an unprivileged user with a read-only filesystem, dropped Linux capabilities, and a health check. The browser loads Pyodide from jsDelivr, so analysis requires internet access on the first run.

## Live demo

Try the [LogLens live demo](https://almaz7869.github.io/loglens-python-security-analyzer/). It executes `analyzer.py` locally in a WebAssembly Python runtime; access-log contents are not sent to a server.

## Detection limits

These are transparent sample triage rules, not a production IDS. Thresholds operate on the supplied file as a whole (they are not a time-window correlation engine), and findings should be reviewed in context before action.
