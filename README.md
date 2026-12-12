# GRC Compliance Automation Platform

A modular and containerized Governance, Risk and Compliance
(GRC) platform designed to automate cybersecurity compliance
assessments and infrastructure security controls.

## Project Objectives

- Automate cybersecurity compliance assessments.
- Collect security configuration data from IT infrastructure.
- Evaluate security controls against compliance policies.
- Identify non-compliance and security risks.
- Provide centralized reporting and remediation recommendations.

## Technology Stack

- Python
- FastAPI
- Streamlit
- PostgreSQL
- YAML
- Docker
- Docker Compose

## Architecture

The platform consists of three Docker services:

- Frontend: Streamlit dashboard.
- Backend: FastAPI and future compliance engine.
- Database: PostgreSQL with persistent storage.

Services communicate through a dedicated Docker network.

## Installation

### Prerequisites

- Docker
- Docker Compose

### Configuration

Copy `.env.example` to `.env` and configure
your own PostgreSQL password.

### Start the platform

```bash
docker compose up -d --build
```

Access the dashboard at:

http://localhost:8501

### Stop the platform

```bash
docker compose down
```

## Security

- Non-root execution for Python containers.
- Internal backend and database services.
- Dashboard restricted to localhost.
- Environment variables for configuration.
- Sensitive configuration excluded from Git.
- Read-only configuration mounts.

## Planned Compliance Frameworks

- ISO/IEC 27001
- ISO/IEC 27005
- NIST CSF
- Moroccan Law 09-08
- Moroccan Law 05-20
- HIPAA

## Project Status

Phase 01 - Docker infrastructure: Completed.

The compliance engine, infrastructure connectors,
database integration and compliance dashboard
are under development or planned.

## Author

Mohamed Amine EL-BAKKOURI