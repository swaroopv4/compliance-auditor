# Autonomous Compliance Auditor

## Badges

![Python 3.11](https://img.shields.io/badge/Python-3.11-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Production%20API-009688)
![LangGraph](https://img.shields.io/badge/LangGraph-Agent%20Orchestration-purple)
![Vertex AI](https://img.shields.io/badge/Vertex%20AI-Gemini%201.5%20Pro-orange)
![GCP](https://img.shields.io/badge/GCP-Cloud%20Run%20%7C%20BigQuery%20%7C%20Firestore-4285F4)

## Project Description

Autonomous Compliance Auditor is a multi-agent AI system that audits Google Cloud Platform infrastructure for SOC2, HIPAA, and GDPR compliance risks. It uses LangGraph to coordinate specialized agents for evidence collection, policy checking, risk scoring, and report writing. Gemini 1.5 Pro on Vertex AI analyzes compliance evidence and helps generate structured audit reports. The system runs as a FastAPI service and is designed for production deployment on Cloud Run with Firestore, BigQuery, Secret Manager, and Cloud Logging.

## Architecture

```text
Client / API Consumer
        |
        v
+-------------------------+
| FastAPI Cloud Run API   |
| /audit, /health, report |
+-----------+-------------+
            |
            v
+-------------------------+
| LangGraph StateGraph    |
| AuditState orchestration|
+-----------+-------------+
            |
            v
+-------------------+     +----------------+     +--------------+     +---------------+
| Evidence Collector| --> | Policy Checker | --> | Risk Scorer  | --> | Report Writer |
| IAM + Logs tools  |     | Gemini + rules |     | CVSS-style   |     | Audit report  |
+---------+---------+     +--------+-------+     +------+-------+     +-------+-------+
          |                        |                    |                     |
          v                        v                    v                     v
  GCP IAM / Logging        Vertex AI Gemini       Risk Scores         Final Report
          |
          v
+----------------+   +----------------+   +----------------+
| Firestore      |   | BigQuery       |   | Cloud Logging  |
| Agent state    |   | Audit results  |   | Traceability   |
+----------------+   +----------------+   +----------------+
```

## Tech Stack

| Technology | Purpose |
| --- | --- |
| Python 3.11 | Main application language. |
| FastAPI | REST API for starting audits and retrieving status/reports. |
| Uvicorn | ASGI server for local and Cloud Run execution. |
| LangGraph | Multi-agent workflow orchestration using `AuditState`. |
| LangChain Core | Tool/function interfaces and LLM integration support. |
| Gemini 1.5 Pro | LLM used for policy analysis and report generation. |
| Vertex AI | Managed GCP platform for Gemini model access. |
| Google Cloud IAM | IAM policy evidence collection and over-permission checks. |
| Cloud Logging | Audit log collection and production application logging. |
| BigQuery | Stores structured audit results. |
| Firestore | Persists audit state between graph steps. |
| Secret Manager | Stores production API keys and secrets. |
| Docker | Containerizes the FastAPI service. |
| Cloud Build | Builds and pushes the container image. |
| Cloud Run | Runs the production API service. |
| Terraform | Creates repeatable GCP infrastructure. |
| Pytest | Unit and graph test framework. |
| Pydantic | Request, response, and tool data validation. |

## Project Structure

```text
compliance-auditor/
├── agents/
│   ├── __init__.py
│   ├── evidence_collector.py
│   ├── policy_checker.py
│   ├── report_writer.py
│   └── risk_scorer.py
├── config/
│   ├── __init__.py
│   └── settings.py
├── graph/
│   ├── __init__.py
│   ├── audit_graph.py
│   └── runner.py
├── schemas/
│   ├── __init__.py
│   ├── agent_state.py
│   └── tool_schemas.py
├── terraform/
│   └── main.tf
├── tests/
│   ├── __init__.py
│   ├── test_graph.py
│   └── test_tools.py
├── tools/
│   ├── __init__.py
│   ├── bigquery_tools.py
│   ├── firestore_tools.py
│   ├── iam_tools.py
│   └── logging_tools.py
├── utils/
│   ├── __init__.py
│   └── logging_utils.py
├── .gitignore
├── cloudbuild.yaml
├── deploy.sh
├── Dockerfile
├── main.py
├── README.md
├── requirements.txt
└── test_local.py
```

`credentials/` is intentionally excluded from git and should only be used for local service account files.

## Prerequisites

- Python 3.11
- Git
- Google Cloud SDK
- Terraform 1.6 or newer
- Docker
- A GCP project with billing enabled
- A service account or Application Default Credentials for local GCP testing
- Access to Vertex AI Gemini models
- A LangSmith API key if tracing is enabled

## Local Setup

1. Clone the repository:

```bash
git clone https://github.com/swaroopv4/compliance-auditor.git
cd compliance-auditor
```

2. Create a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

On Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Create a local `.env` file:

```text
GCP_PROJECT_ID=your-gcp-project-id
GCP_REGION=us-central1
GOOGLE_APPLICATION_CREDENTIALS=./credentials/service-account.json
VERTEX_AI_MODEL=gemini-1.5-pro
LANGCHAIN_API_KEY=your-langsmith-key
LANGCHAIN_TRACING_V2=true
LANGCHAIN_PROJECT=compliance-auditor
ENVIRONMENT=development
```

5. Add local credentials only if needed:

```text
credentials/service-account.json
```

Do not commit `.env`, credentials, JSON key files, or secrets.

## Run Tests

Run unit and graph tests:

```bash
pytest
```

Run the local mocked full pipeline:

```bash
python test_local.py --project-id concise-metrics-485907-q1
```

Run real GCP integration tests only when credentials are available:

```bash
RUN_REAL_GCP_TESTS=true pytest tests/test_graph.py
```

## Run Locally

Start the API:

```bash
uvicorn main:app --reload
```

Open:

```text
http://localhost:8000
```

## API Endpoints

### GET `/`

Returns service metadata.

Example response:

```json
{
  "project": "Autonomous Compliance Auditor",
  "status": "running",
  "environment": "development"
}
```

### GET `/health`

Returns a lightweight health check.

Example response:

```json
{
  "status": "healthy"
}
```

### POST `/audit`

Starts a compliance audit.

Example request:

```json
{
  "project_id": "concise-metrics-485907-q1",
  "frameworks": ["SOC2", "HIPAA", "GDPR"]
}
```

Example response:

```json
{
  "audit_id": "8e8a6b95-2d6e-4cb6-a0de-534f2e4d1f9a",
  "project_id": "concise-metrics-485907-q1",
  "status": "complete",
  "summary": {
    "frameworks": ["SOC2", "HIPAA", "GDPR"],
    "findings_count": 4,
    "risk_summary": {
      "critical": 1,
      "high": 2,
      "medium": 1,
      "low": 0,
      "total": 4
    },
    "errors": []
  }
}
```

### GET `/audit/{audit_id}`

Returns stored audit status from Firestore.

Example response:

```json
{
  "audit_id": "8e8a6b95-2d6e-4cb6-a0de-534f2e4d1f9a",
  "project_id": "concise-metrics-485907-q1",
  "status": "complete",
  "current_agent": "report_writer",
  "errors": []
}
```

### GET `/audit/{audit_id}/report`

Returns the full generated audit report.

Example response:

```json
{
  "audit_id": "8e8a6b95-2d6e-4cb6-a0de-534f2e4d1f9a",
  "report": "# Autonomous Compliance Audit Report\n\n## Executive Summary\n..."
}
```

## Deploy to GCP Cloud Run

1. Store the LangSmith key in Secret Manager:

```bash
printf '%s' "$LANGCHAIN_API_KEY" | gcloud secrets versions add langchain-api-key --data-file=-
```

2. Deploy with the provided script:

```bash
chmod +x deploy.sh
./deploy.sh
```

3. Or deploy with Cloud Build:

```bash
gcloud builds submit --config cloudbuild.yaml .
```

The deployment uses:

- Cloud Run
- Artifact image in Google Container Registry
- Firestore native mode
- BigQuery dataset and table
- Secret Manager
- Cloud Logging
- Dedicated service account `compliance-auditor-sa`

## Environment Variables

| Variable | Required | Description |
| --- | --- | --- |
| `GCP_PROJECT_ID` | Yes | GCP project to audit and run in. |
| `GCP_REGION` | Yes | GCP region, usually `us-central1`. |
| `GOOGLE_APPLICATION_CREDENTIALS` | Local only | Local service account path. Not needed on Cloud Run. |
| `VERTEX_AI_MODEL` | Yes | Vertex AI model, usually `gemini-1.5-pro`. |
| `LANGCHAIN_API_KEY` | Yes | LangSmith API key. Use Secret Manager in production. |
| `LANGCHAIN_TRACING_V2` | Yes | Enables LangSmith tracing. |
| `LANGCHAIN_PROJECT` | Yes | LangSmith project name. |
| `ENVIRONMENT` | Yes | `development` or `production`. |

## Security Notes

- `.env` is ignored and must never be committed.
- `credentials/` is ignored and must never be committed.
- JSON key files are ignored.
- Production secrets should be stored in Secret Manager.
- Cloud Run is deployed without unauthenticated public access.
- The service uses a dedicated runtime service account.
- Logs include `audit_id` for traceability.
- Terraform should be used for repeatable infrastructure changes.

## Future Improvements

- Add a web dashboard for audit history and reports.
- Add more GCP services such as Cloud Storage, Cloud SQL, GKE, and VPC firewall checks.
- Add framework-specific control mapping for SOC2, HIPAA, and GDPR.
- Add scheduled audits with Cloud Scheduler.
- Add Slack or email notifications for critical findings.
- Add signed report export to PDF.
- Add stronger retry policies and dead-letter handling for long-running audits.

## License

MIT License

