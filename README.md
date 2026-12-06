# Zero-Trust API & Repo Security Auditor

Built for **TATVA – National Hackathon 2026** (Open Problem Statement).

## Problem Statement
Developers frequently commit hardcoded API keys, wildcard CORS policies, disabled TLS verification, and unsafe dynamic execution (`eval`, `shell=True`) into repositories.

## Solution
A hybrid static-analysis and AI remediation web application combining:
1. **Regex Secret & Config Scanner:** Detects exposed API keys (`AIza...`, `AKIA...`), hardcoded credentials, `verify=False`, and wildcard CORS (`*`).
2. **Python AST Analyzer:** Inspects abstract syntax trees to catch `eval()`, `exec()`, and `subprocess(..., shell=True)` command injection risks.
3. **AI Remediation Engine (Gemini):** Generates secure replacement code alongside deterministic fallback fixes.

## Run Locally
```bash
pip install -r requirements.txt
streamlit run app.py
