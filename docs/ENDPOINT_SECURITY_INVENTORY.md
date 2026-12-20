# DFIS API Endpoint Security Inventory

Automated audit generated directly from FastAPI router registration.

| Method | Path | Auth Required | Required Roles | Case Isolation Guard | Security Classification / Justification |
| :--- | :--- | :---: | :--- | :---: | :--- |
| `POST` | `/api/auth/login` | **NO** | None (Public) | N/A (Global / Non-case) | Public credential authentication endpoint (returns session token upon valid bcrypt verification). |
| `POST` | `/api/auth/logout` | **YES** | All Authenticated | N/A (Global / Non-case) | Session revocation endpoint (requires valid Bearer token or session cookie). |
| `GET` | `/api/auth/me` | **YES** | All Authenticated | N/A (Global / Non-case) | Authenticated user profile endpoint (returns caller identity and role). |
| `GET` | `/api/cases` | **YES** | admin, analyst, examiner, investigator, viewer | N/A (Global / Non-case) | Authenticated & RBAC Enforced. |
| `POST` | `/api/cases` | **YES** | admin, examiner, investigator | N/A (Global / Non-case) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `POST` | `/api/cases/{case_id}/acquire` | **YES** | admin, examiner, investigator | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `POST` | `/api/cases/{case_id}/analyze` | **YES** | admin, analyst, examiner, investigator | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}/artifacts` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `POST` | `/api/cases/{case_id}/chat` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}/detections` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `POST` | `/api/cases/{case_id}/detections/run` | **YES** | admin, analyst, examiner, investigator | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}/detections/{detection_id}` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `PATCH` | `/api/cases/{case_id}/detections/{detection_id}` | **YES** | admin, examiner, investigator | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}/evidence` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `POST` | `/api/cases/{case_id}/evidence` | **YES** | admin, examiner, investigator | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}/evidence/{evidence_id}/download` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}/graph` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}/investigation` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}/recommendations` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `PATCH` | `/api/cases/{case_id}/recommendations/{rec_id}` | **YES** | admin, examiner, investigator | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}/report` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}/report.json` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `POST` | `/api/cases/{case_id}/reprocess` | **YES** | admin, examiner, investigator | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/cases/{case_id}/timeline` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `POST` | `/api/cases/{case_id}/verify/{evidence_id}` | **YES** | admin, analyst, examiner, investigator, viewer | YES (`verify_case_access`) | Authenticated & RBAC Enforced. |
| `GET` | `/api/detections/rules` | **NO** | None (Public) | N/A (Global / Non-case) | Forensic detection rule catalog (permits pre-login inspection of standard Sigma/YARA rule sets). |
| `POST` | `/api/detections/rules` | **YES** | admin, examiner | N/A (Global / Non-case) | Authenticated & RBAC Enforced. |
| `POST` | `/api/detections/rules/validate` | **NO** | None (Public) | N/A (Global / Non-case) | Stateless rule syntax validator (no database mutations or forensic data access). |
| `GET` | `/api/health` | **NO** | None (Public) | N/A (Global / Non-case) | Public service liveness probe for container orchestrators and load balancers. |
| `POST` | `/api/llm/config` | **YES** | admin, examiner | N/A (Global / Non-case) | Authenticated & RBAC Enforced. |
| `GET` | `/api/llm/status` | **YES** | admin, analyst, examiner, investigator, viewer | N/A (Global / Non-case) | Authenticated & RBAC Enforced. |
