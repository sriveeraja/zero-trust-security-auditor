import ast
import os
import re
import streamlit as st

st.set_page_config(page_title="Zero-Trust Security Auditor", layout="wide")

SECRET_RULES = [
    ("SEC-001", "CRITICAL", "Hardcoded Google / Gemini API Key", r"AIza[0-9A-Za-z\-_]{10,}",
     "Store keys in environment variables (`os.getenv('GEMINI_API_KEY')`) and rotate exposed keys."),
    ("SEC-002", "CRITICAL", "Hardcoded AWS Access Key", r"AKIA[0-9A-Z]{10,}",
     "Remove hardcoded AWS credentials and use IAM roles or environment variables."),
    ("SEC-003", "HIGH", "Hardcoded Password / Token Literal",
     r"(?i)(api_key|secret_key|password|passwd|token)\s*=\s*['\"][^'\"]{6,}['\"]",
     "Move secrets into a `.env` file excluded via `.gitignore`."),
    ("NET-001", "MEDIUM", "SSL Verification Disabled (verify=False)", r"verify\s*=\s*False",
     "Set `verify=True` to prevent man-in-the-middle interception."),
    ("API-001", "MEDIUM", "Wildcard CORS Origin (*)", r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]",
     "Restrict `allow_origins` to explicit trusted frontend domains."),
]

SEVERITY_WEIGHTS = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10}

SAMPLE_VULNERABLE_CODE = '''from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import subprocess
import requests

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"])

GEMINI_API_KEY = "AIzaSyFakeDemoKey1234567890"
DB_PASSWORD = "SuperSecretDemoPassword123"

@app.get("/debug")
def run_diag(user_expr: str, host: str):
    calc = eval(user_expr)
    ping = subprocess.check_output(f"ping -n 1 {host}", shell=True)
    resp = requests.get("https://internal.example.local/health", verify=False)
    return {"calc": calc, "status": resp.status_code}
'''


def scan_python_ast(code: str) -> list[dict]:
    findings = []
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr

            if func_name in {"eval", "exec"}:
                findings.append({
                    "rule_id": "AST-001",
                    "severity": "HIGH",
                    "title": f"Unsafe Dynamic Execution (`{func_name}`)",
                    "line": getattr(node, "lineno", 1),
                    "fix": "Replace `eval`/`exec` with `ast.literal_eval()` or explicit logic.",
                })

            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    findings.append({
                        "rule_id": "AST-002",
                        "severity": "HIGH",
                        "title": "Command Injection Risk (`shell=True`)",
                        "line": getattr(node, "lineno", 1),
                        "fix": "Pass arguments as a list with `shell=False`.",
                    })
    return findings


def run_audit(code: str) -> dict:
    lines = code.splitlines()
    findings = []

    for idx, line in enumerate(lines, start=1):
        for rule_id, severity, title, pattern, fix in SECRET_RULES:
            if re.search(pattern, line):
                findings.append({
                    "rule_id": rule_id,
                    "severity": severity,
                    "title": title,
                    "line": idx,
                    "snippet": line.strip()[:140],
                    "fix": fix,
                })

    for item in scan_python_ast(code):
        line_no = item["line"]
        item["snippet"] = lines[line_no - 1].strip()[:140] if 0 < line_no <= len(lines) else ""
        findings.append(item)

    findings.sort(key=lambda x: x["line"])
    score = min(100, sum(SEVERITY_WEIGHTS.get(f["severity"], 10) for f in findings))
    return {"risk_score": score, "findings": findings}


def get_ai_patch(code: str, findings: list[dict]) -> str:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return "Set GEMINI_API_KEY in Command Prompt to generate a full AI-rewritten secure file, or apply the rule-by-rule fixes above."
    try:
        from google import genai
        client = genai.Client(api_key=api_key)
        summary = "\n".join(f"- Line {f['line']} [{f['severity']}]: {f['title']}" for f in findings)
        prompt = (
            "Rewrite this code to fix all listed security issues while keeping functionality intact. "
            "Use os.getenv for secrets. Return only the patched code.\n\n"
            f"Issues:\n{summary}\n\nCode:\n{code}"
        )
        response = client.models.generate_content(model="gemini-2.5-flash", contents=prompt)
        return response.text.strip()
    except Exception as exc:
        return f"AI patch unavailable ({exc}). Follow the deterministic fixes listed per finding."


st.title("Zero-Trust API & Repo Security Auditor")
st.caption("Hybrid Regex + Python AST + AI Remediation Scanner")

if "source_code" not in st.session_state:
    st.session_state.source_code = SAMPLE_VULNERABLE_CODE

col1, col2 = st.columns([1, 1])

with col1:
    c_load, c_clear = st.columns(2)
    if c_load.button("Load Vulnerable Sample"):
        st.session_state.source_code = SAMPLE_VULNERABLE_CODE
    if c_clear.button("Clear Editor"):
        st.session_state.source_code = ""

    uploaded = st.file_uploader("Or upload a code/config file (.py, .js, .env, .json)", type=["py", "js", "ts", "env", "json", "txt"])
    if uploaded is not None:
        st.session_state.source_code = uploaded.read().decode("utf-8", errors="ignore")

    code_text = st.text_area("Source Code to Audit", value=st.session_state.source_code, height=340)
    use_ai = st.checkbox("Generate full AI-patched code (requires GEMINI_API_KEY)", value=bool(os.getenv("GEMINI_API_KEY")))
    scan_clicked = st.button("Run Security Audit", type="primary", use_container_width=True)

with col2:
    if scan_clicked and code_text.strip():
        report = run_audit(code_text)
        findings = report["findings"]

        m1, m2, m3 = st.columns(3)
        m1.metric("Risk Score", f"{report['risk_score']} / 100")
        m2.metric("Total Findings", len(findings))
        m3.metric("Critical Issues", sum(1 for f in findings if f["severity"] == "CRITICAL"))

        if not findings:
            st.success("No known secrets or unsafe patterns detected.")
        else:
            for f in findings:
                with st.expander(f"[{f['severity']}] Line {f['line']} — {f['title']} ({f['rule_id']})", expanded=True):
                    st.code(f["snippet"], language="python")
                    st.markdown(f"**Recommended Fix:** {f['fix']}")

            if use_ai:
                st.subheader("AI-Patched Secure Version")
                st.code(get_ai_patch(code_text, findings), language="python")
    else:
        st.info("Click **Run Security Audit** on the left to inspect the pre-loaded sample or your own file.")