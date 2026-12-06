<div align="center">
  <img src="assests/cloudguard.svg" width="104" alt="CloudGuard cloud and shield logo" />
  <h1>CloudGuard</h1>
  <p><strong>AWS Security Posture & Compliance Intelligence</strong></p>
  <p>Discover cloud assets. Validate security controls. Prioritize risk. Deliver audit-ready evidence.</p>
  <img alt="Python" src="https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white" />
  <img alt="AWS" src="https://img.shields.io/badge/AWS-CSPM-FF9900?style=flat-square" />
  <img alt="Streamlit" src="https://img.shields.io/badge/Streamlit-Dashboard-FF4B4B?style=flat-square&logo=streamlit&logoColor=white" />
  <img alt="GRC" src="https://img.shields.io/badge/GRC-Control%20Mapping-6366F1?style=flat-square" />
  <img alt="Read only" src="https://img.shields.io/badge/AWS%20Operations-Read%20Only-059669?style=flat-square" />
  <p><a href="#overview">Overview</a> · <a href="#architecture">Architecture</a> · <a href="#security-checks">Security checks</a> · <a href="#getting-started">Quick start</a> · <a href="#validation">Validation</a></p>
</div>

---

## Overview

CloudGuard is a Python-based Cloud Security Posture Management (CSPM) and Governance, Risk and Compliance (GRC) platform for AWS. It turns cloud configuration metadata into actionable security findings, resource-level assessment evidence, indicative compliance control mappings and prioritized remediation recommendations.

Unlike a findings-only scanner, CloudGuard distinguishes verified passing checks from violations, execution errors and unevaluated resources. Its interactive Streamlit dashboard and downloadable PDF report connect technical security assessment with governance and audit workflows.

<img width="1851" height="930" alt="posture-dashboard" src="https://github.com/user-attachments/assets/6deebb9f-e843-4dc6-9295-4dc327c87df0" />

| Security coverage | Control intelligence | Reporting |
| :--- | :--- | :--- |
| 5 scanner categories | 15 technical check types | Interactive dashboard |
| Automated asset discovery | ISO 27001, NIST SP 800-53, CIS Controls | PDF and CSV exports |
| Resource-level evidence | Coverage-aware evaluation | Risk-ranked remediation |

## Dashboard

The light-mode, blue–violet gradient interface provides a security posture overview and dedicated investigation workspaces.

<!-- Add sanitized screenshots to screenshots/ and uncomment the matching lines below. -->
<!-- ![CloudGuard posture dashboard](screenshots/posture-dashboard.png) -->
<!-- ![Evidence explorer](screenshots/evidence-explorer.png) -->

| Workspace | Capability |
| :--- | :--- |
| **Posture** | Findings distribution, check outcomes, service-level results and control drill-down |
| **Asset register** | Searchable cloud inventory and linked security evidence |
| **Evidence explorer** | Filter resource checks by service, outcome and resource; inspect raw evidence |
| **Control mapping** | Trace technical checks to framework controls and coverage evidence |
| **Risk register** | Filter and prioritize findings by heuristic risk score |
| **Assessment centre** | Verify AWS identity and launch a fresh read-only assessment |
| **Report centre** | Generate PDF assessments and export evidence and risk data |

## Architecture

```mermaid
flowchart TD
    A[Configured AWS environment] --> B[Asset discovery / Boto3]
    B --> C[Asset inventory]
    C --> D[Security group scanner]
    C --> E[S3 scanner]
    C --> F[IAM scanner]
    C --> G[EC2 scanner]
    C --> H[CloudTrail scanner]
    D & E & F & G & H --> I[Assessment engine]
    I --> J[Findings and resource evidence]
    J --> K[Compliance mapping]
    J --> L[Coverage-aware evaluator]
    K --> M[Risk engine]
    C & J & L & M --> N[Streamlit dashboard]
    N --> O[PDF and CSV exports]
    classDef cloud fill:#e0e7ff,stroke:#4f46e5,color:#1e1b4b
    classDef output fill:#dbeafe,stroke:#2563eb,color:#172554
    class A,B,C,I,J cloud
    class N,O output
```

**Workflow:** Discover → Assess → Collect evidence → Map controls → Evaluate coverage → Prioritize risk → Report.

## Security checks

| Check ID | Service | Assessment objective |
| :--- | :--- | :--- |
| CG-NET-001 | Network | Detect unrestricted SSH ingress (IPv4/IPv6) |
| CG-NET-002 | Network | Detect unrestricted RDP ingress (IPv4/IPv6) |
| CG-S3-001 | S3 | Verify bucket-level Block Public Access settings |
| CG-S3-002 | S3 | Verify default bucket encryption configuration |
| CG-S3-003 | S3 | Verify bucket versioning |
| CG-S3-004 | S3 | Verify server access logging |
| CG-IAM-001 | IAM | Check registered MFA for console-access users |
| CG-IAM-002 | IAM | Check active access key age against a 90-day threshold |
| CG-IAM-003 | IAM | Detect directly attached AdministratorAccess policy |
| CG-EC2-001 | EC2 | Detect public IPv4 assignment |
| CG-EC2-002 | EC2 | Verify root EBS volume encryption |
| CG-EC2-003 | EC2 | Verify IMDSv2 token requirement |
| CG-LOG-001 | CloudTrail | Check presence of a multi-region trail |
| CG-LOG-002 | CloudTrail | Verify trail logging status |
| CG-LOG-003 | CloudTrail | Verify log file integrity validation |

### Evidence-based assessment

| Outcome | Meaning |
| :--- | :--- |
| 🟢 `PASS` | Explicit successful evidence; aggregate PASS also requires coverage attestation |
| 🔴 `FAIL` | A security check identified a violation |
| 🟠 `ERROR` | An execution or API error prevented evaluation |
| ⚪ `NOT_EVALUATED` | Insufficient evidence or no applicable evaluation |

### Compliance & risk

CloudGuard maps technical findings to relevant ISO/IEC 27001 Annex A, NIST SP 800-53 and CIS Controls references. For example, unrestricted SSH ingress maps to ISO A.8.20, NIST AC-4 / SC-7 and CIS 12.2 in the project's mapping catalog.

The risk engine uses severity and potential exposure factors to prioritize remediation. Scores are project-defined heuristics, not CVSS ratings or measured business impact. Mapping references are indicative, not independently validated certifications.

## Technology stack

| Layer | Technologies |
| :--- | :--- |
| Cloud integration | AWS IAM, EC2, S3, CloudTrail; Boto3 / Botocore |
| Assessment and governance | Python, JSON, deterministic security rules |
| Dashboard | Streamlit, Plotly, pandas |
| Reporting | ReportLab, PDF, CSV |
| Testing | Python unittest, simulated AWS clients |

## Getting started

### Prerequisites

- Python and Git installed locally
- Download AWS CLI v2
- An AWS account you are authorized to assess
- AWS credentials configured through the AWS credential provider used by `aws_connector/aws_client.py`
- Least-privilege permissions for the required discovery and assessment APIs

### 1. Install dependencies

Clone or download this repository from GitHub, then open PowerShell in the repository root.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### 2. Configure AWS access

Use a configured AWS profile (the development environment uses `cloudguard` and `ap-south-1`). Review the profile and region configuration in `aws_connector/aws_client.py` before running. Prefer temporary credentials and do not embed secrets in source files. Grant only the necessary read-only discovery and inspection permissions; access denials are reported as errors.

### 3. Run the assessment

```powershell
python run_cloudguard.py
```

The runner refreshes the asset inventory and executes discovery, security assessment, compliance mapping, coverage evaluation and risk scoring in one workflow.

### 4. Launch the dashboard

```powershell
python -m streamlit run app.py
```

Open the local URL printed by Streamlit. Use the **Assessment centre** to refresh the assessment and the **Report centre** to generate reports.

## Project structure

```text
CloudGuard/
├── assets/                 # Project branding
├── aws_connector/          # AWS client configuration
├── discovery/              # Asset discovery and inventory
├── scanner/                # Five security scanners and evidence helpers
├── assessment/             # Assessment orchestration
├── compliance/             # Control mapping and coverage evaluation
├── risk/                   # Risk scoring and prioritization
├── tests/                  # Offline regression tests
├── .streamlit/             # Dashboard theme
├── app.py                  # Interactive dashboard
├── report_builder.py       # PDF generation
├── run_cloudguard.py       # End-to-end assessment runner
├── requirements.txt
└── README.md
```

Runtime outputs are stored locally under `data/`: asset inventory (JSON/CSV), security findings, compliance findings, compliance evaluation and risk findings. These reports may contain sensitive resource metadata and should not be committed.

## Validation

### Automated regression testing

From the repository root:

```powershell
python -m unittest discover -s tests -p "test_stage1.py" -v
```

Six offline regression tests passed in the development environment, covering the 15 check types in simulated scenarios, discovery failure handling, missing trails, API errors, report generation and missing coverage evidence.

### Live AWS assessment

A development assessment produced the following results after resolving a missing S3 read permission. Counts are a historical snapshot, not hardcoded dashboard values.

| Metric | Result |
| :--- | ---: |
| Discovered assets | 37 |
| Resource-level evaluations | 69 |
| Passing resource checks | 51 |
| Failed resource checks | 17 |
| Execution errors | 0 |
| Unevaluated resource checks | 1 |
| Passing check types | 10 / 15 |

These results demonstrate detection and evidence collection, not certification or a comprehensive security guarantee.

## Security boundaries & limitations

- AWS operations are read-only; no automatic remediation is executed. API usage may incur costs.
- EC2 and security groups are scoped to the configured region; CloudTrail checks cover visible trails. Inventory and configuration may change during assessment.
- IAM checks cover users, not all effective permissions, roles, root accounts or federated identities. MFA registration is not proof of MFA enforcement.
- S3 checks cover general-purpose bucket configuration, not all objects or effective public access; server access logging is not the only audit mechanism.
- Public IPv4 assignment is not proof of internet reachability; root EBS encryption does not assess every attached volume.
- Framework mappings are indicative; check pass rates are not formal compliance percentages.
- Keep credentials, scan reports and unsanitized screenshots out of public version control.

## Roadmap

- [x] Automated cloud asset discovery
- [x] Five security scanners and 15 technical check types
- [x] Resource-level evidence and coverage-aware evaluation
- [x] Compliance mapping and risk scoring
- [x] Interactive dashboard and PDF / CSV reporting
- [ ] Evidence-grounded AI Security Analyst
- [ ] Historical assessments and compliance drift detection
- [ ] Expanded multi-region coverage

---

<div align="center">
  <strong>CloudGuard</strong><br />
  Cloud security engineering × Governance, Risk & Compliance<br />
  Built as an MSc Cybersecurity portfolio project.
</div>
