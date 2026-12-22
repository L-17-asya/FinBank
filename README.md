# FinBank
Banking Management Project
LogSight – Intelligent Log Analytics & Root-Cause Diagnostics Platform
A full-stack, deterministic, rule-based AWS log analytics and automated root-cause diagnostics platform built with React + Vite + Tailwind CSS + Recharts and Python Flask.
Features (All 14 Modules)
Dashboard – Real-time summary cards, interactive Recharts graphs, error trends, and recent activity.
Log Ingestion – Upload JSON files, paste manual JSON, validate canonical schema, redact sensitive fields, or generate 120 sample logs.
Log Explorer – Search, multi-filter (service, severity, error code, environment), sort, paginate, expand raw JSON, export JSON/CSV.
Service Monitoring – Health cards for 6 microservices with click-through to filtered logs.
Error Classification – Deterministic rule-based taxonomy classification and rule viewer.
Recurring Errors – Normalized error signatures, occurrence counts, recurrence %, and inspection modal.
Anomaly Detection – Configurable time-window rules (1m, 5m, 15m, 30m, 1h).
Root Cause Diagnostics – Rule-based suspected root causes (clearly labeled as unconfirmed), evidence, and remediation steps.
Alerts & Notifications – Amazon SNS integration, alert history, manual test alerts, and email subscriptions.
Diagnostic Reports – Daily/weekly report generation with downloadable PDF and CSV exports.
Storage Management – Amazon S3 layout (`year/month/day/service`), lifecycle expiration, and application-level `< 5 GB` quota check.
Security & IAM – Least-privilege IAM policy overview, PII redaction, and role-based EC2 access.
System Health – Backend, EC2, S3, DynamoDB, and SNS health indicators with pipeline telemetry.
Settings – Configurable anomaly thresholds and Reset Demo Data with confirmation.
Quick Start (Local Simulation Mode — No AWS Keys Needed)
1. Start the Backend
```bash
cd backend
python -m pip install -r requirements.txt
python app.py
```
Backend runs at `http://localhost:5000` and automatically seeds 120 realistic structured logs on first launch.
2. Start the Frontend
```bash
cd frontend
npm install
npm run dev
```
Frontend runs at `http://localhost:5173` (with Vite proxy to `http://localhost:5000/api`).
AWS Deployment
Copy `.env.example` to `.env` and set `SIMULATION_MODE=false` along with your bucket and SNS topic ARN.
Attach `infrastructure/iam/logsight_ec2_policy.json` to your EC2 IAM Role (no static access keys).
Apply `infrastructure/s3/lifecycle_policy.json` to your S3 bucket.
Run `infrastructure/dynamodb/create_tables.sh` to create `LogRecords`, `ErrorSignatures`, `Incidents`, and `AlertHistory`.
Run `infrastructure/sns/setup_sns.sh` to create the SNS topic and subscribe your email.
Run `infrastructure/ec2/setup_ec2.sh` on your EC2 instance to install dependencies and serve Flask via Gunicorn.
Demo Walkthrough
Click Generate Demo Incident in the top bar to inject 24 database failure logs, run classification, detect recurring signatures, trigger anomaly rules, generate a root-cause diagnostic incident, emit a simulated SNS alert, and update every chart live.
