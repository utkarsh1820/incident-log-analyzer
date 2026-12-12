# Incident Log Analyzer

A small SRE-focused web app that turns pasted/uploaded application logs into:
- a severity-coded, collapsible incident timeline;
- grouped and counted error patterns with first/last occurrence;
- the top 10 unique patterns sent to the analysis stage;
- ranked root-cause hypotheses with confidence and evidence;
- suggested debugging steps.

## Architecture and engineering decisions

**Language: Python 3.11.** Log parsing, regular expressions, timestamp handling, JSON, testing, and the Streamlit ecosystem are straightforward in Python. This keeps the project small enough to understand and modify during a lab evaluation.

**UI: Streamlit.** It provides file upload, text input, expanders, metrics, and download controls without requiring a separate JavaScript frontend. The timeline is collapsible and severity-coded.

**Preprocessing before the LLM.** Exact duplicate lines are removed. Variable numbers, UUIDs, hexadecimal values, and request/user IDs are normalized to group recurring messages. The analyzer computes counts, first/last timestamps, severity, and retains only the top 10 patterns plus up to 30 timeline events for the model. This reduces repeated prompt content and helps avoid sending thousands of raw lines.

**LLM: optional OpenAI API.** When `OPENAI_API_KEY` is present, the condensed data is sent for JSON-structured analysis. If the key is absent or the API call fails, deterministic local rules provide useful results. The LLM output is a hypothesis, not proof; validate it against metrics, traces, deployments, and database/network telemetry.

## Run locally

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Open the local URL printed by Streamlit (normally http://localhost:8501).

## Enable optional LLM analysis

1. Copy `.env.example` to `.env`.
2. Put your own API key in `.env`.
3. Export the variables before launching the app. Streamlit does not automatically load `.env`; install `python-dotenv` and load it if you want automatic local loading, or export variables in your terminal.

Linux/macOS:
```bash
export OPENAI_API_KEY="your-key"
export OPENAI_MODEL="gpt-4o-mini"
streamlit run app.py
```

PowerShell:
```powershell
$env:OPENAI_API_KEY="your-key"
$env:OPENAI_MODEL="gpt-4o-mini"
streamlit run app.py
```

Never commit `.env`, API keys, production logs, passwords, tokens, or personal data. `.gitignore` excludes `.env`. Use synthetic or sanitized logs for demos.

## Sample incidents

Choose any planted incident from the dropdown:
- `database_pool.log`: connection pool exhaustion;
- `slow_query.log`: slow query after deployment;
- `network_error.log`: upstream/network interruption;
- `python_traceback.log`: application exception;
- `nginx_upstream.log`: Nginx upstream failure.

The known root cause is documented in `samples/README.md`. These files are synthetic test fixtures.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Docker

```bash
docker build -t incident-log-analyzer .
docker run --rm -p 8501:8501 incident-log-analyzer
```

For LLM mode, pass the key as a runtime environment variable (do not bake it into the image):
```bash
docker run --rm -p 8501:8501 -e OPENAI_API_KEY="$OPENAI_API_KEY" incident-log-analyzer
```

## Processing flow

Raw logs → exact deduplication → timestamp/severity extraction → variable-value normalization → pattern grouping/counts → compact JSON summary → optional LLM → timeline + ranked hypotheses + next steps.

## Current limitations / sensible future improvements

- Timestamp support currently targets common ISO-like `YYYY-MM-DD HH:MM:SS` and ISO-8601 formats.
- Multiline Python tracebacks are retained as individual lines; a production parser should attach continuation lines to their preceding exception event.
- Compression percentage compares compact JSON character count with raw input character count. It is a practical size proxy, not an exact tokenizer count. For a true token measurement, add the provider's tokenizer.
- The local root-cause rules are signature-based. Add service-specific patterns and validate them against a labeled incident dataset before using operationally.
- Do not send sensitive production logs to an external model unless your organization's data-handling policy permits it.
