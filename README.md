# NetTriage: From Alert Flood to First Action

An AI-assisted local network incident triage dashboard powered by the **Gemini 4 API**. NetTriage ingests synthetic network alerts and topology graphs, correlates causal cascades separately from unrelated simultaneous outages, reports probable root causes with cited evidence and calibrated confidence, enforces safe read-only CLI troubleshooting command guardrails, and generates a copyable incident summary.

## Security & Scope Guarantees
- **Local-only by default:** Binds to `127.0.0.1` (`localhost`). The explicitly enabled Cloud Run demo exposes only the three built-in synthetic datasets and ignores client model overrides. It caches successful Gemini output and limits upstream attempts per process.
- **Synthetic-only:** Never connects to production routers, switches, DNS servers, SSH, or SNMP endpoints, and rejects payloads containing credential or live-execution fields.
- **Server-side credentials only:** Reads `GEMINI_API_KEY` (or `GOOGLE_API_KEY`) strictly from server-side environment variables or a local gitignored `.env` file and sends it via the `x-goog-api-key` HTTP header. API keys are never exposed to the browser or logs.
- **Read-only CLI guardrail:** Every AI-suggested command is validated server-side against an explicit read-only diagnostic allowlist and destructive-command denylist.

## Quickstart

1. Export your event-approved Gemini API key (or copy `.env.example` to `.env`):
   ```bash
   export GEMINI_API_KEY="your_event_approved_key"
   # Optional: pin a specific Gemini 4 model (default "auto" picks the best available Gemini 4 model under your key)
   export GEMINI_MODEL="auto"
   ```
2. Start the local server (Python 3.9+ standard library, zero external installs required):
   ```bash
   python3 server.py
   ```
3. Open `http://127.0.0.1:8080` in your browser.

## Built-in Demo Datasets
- **Demo A (`data/dataset_a.json`):** `wan-edge-01` uplink down (`ALT-101`), BGP neighbor down (`ALT-102`), and reachability failure on dependent devices (`ALT-103`) → **1 correlated incident**.
- **Demo B (`data/dataset_b.json`):** Same three WAN cascade alerts plus an unrelated internal DNS outage on `dns-srv-01` (`ALT-204`) → **2 distinct incidents**.
- **Sparse Evidence (`data/dataset_sparse.json`):** Ambiguous symptom alert with missing upstream telemetry → verifies honest low confidence and `missing_evidence` reporting.

## Running Acceptance Tests
```bash
python3 -m unittest discover -s tests -v
```
To include live Gemini 4 correlation checks against Dataset A, Dataset B, and Sparse Evidence, ensure `GEMINI_API_KEY` is exported before running `unittest`.


## Architecture

```text
Browser dashboard  ->  Python HTTP API  ->  synthetic payload validation
                                                 |
                                        topology adjacency + alerts
                                                 |
                                         Gemini 4 structured JSON
                                                 |
                                    schema/evidence/command validation
                                                 |
                         topology + correlated incidents + safe first action
```

The backend does not execute commands, open network-device sessions, or collect
live network data. When Gemini is unavailable, the dashboard shows raw alerts and
an explicit error instead of fabricating an AI result.

## Cloud Run hosted demo (using event-approved credits only)

The Dockerfile starts a hosted demo bound to `0.0.0.0:$PORT` as required by
Cloud Run. Hosted mode rejects requests that do not exactly match the normalized
built-in demo datasets and accepts no client-selected model overrides. Successful
results are cached per dataset and each instance limits total Gemini generation
attempts (default six). The hosted demo disables custom JSON editing in the UI;
use the local version to experiment with custom synthetic data.

Only deploy in a sprint-approved project with valid credits and event-approved
Gemini access. Configure a server-side `GEMINI_API_KEY` secret; never put the key
in the repo, Docker image or public URL. Use Cloud Run with minimum instances 0,
maximum instances 1, and a request timeout above the Gemini 90-second timeout.
The cache/cap is per process, not a billing guarantee: set provider quota/budget
alerts, monitor credits, and shut the service down before the credits expire.

Example build/run (after securely configuring your own approved key in your shell):

```bash
docker build -t nettriage .
docker run --rm -p 8080:8080 --env GEMINI_API_KEY --env GEMINI_MODEL=auto nettriage
```

Visit `http://localhost:8080`. In either local or hosted mode, use Demo A and
click **Run Gemini 4 Triage** to locate the WAN failure, then Demo B to verify
the DNS outage stays separate. Sparse Evidence demonstrates calibrated uncertainty.
A successful API generation is required; no offline triage result is substituted.


## Offline acceptance-fixture demonstration

The default and normal mode uses the Gemini API; API errors remain explicit. If
live Gemini quota is unavailable, an operator may explicitly set
`NETTRIAGE_OFFLINE_FIXTURES=1` **only** with hosted mode. This runs the pre-existing,
hand-authored acceptance-test response fixtures through the real schema/evidence/
command validator. It does not call Gemini, does not represent that inference
occurred, and supports only the fixed synthetic datasets. The screen and copied
reports label every result OFFLINE TEST FIXTURE — not a live Gemini response.
Disable this flag to use real Gemini when eligible quota is available.
