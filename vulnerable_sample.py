from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import subprocess
import requests

app = FastAPI(title="Demo Service")

# Issue 1: Wildcard CORS origin (API-001)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
)

# Issue 2, 3 & 4: Hardcoded synthetic secrets (SEC-001, SEC-002, SEC-003)
GEMINI_API_KEY = "AIzaSyFakeDemoKey1234567890"
AWS_ACCESS_KEY = "AKIAFAKE1234567890DEMO"
DB_PASSWORD = "SuperSecretDemoPassword123"


@app.get("/diagnostics")
def run_diagnostics(expression: str, target_host: str):
    # Issue 5: Unsafe dynamic code execution (AST-001)
    result = eval(expression)

    # Issue 6: Command injection via shell=True (AST-002)
    ping_output = subprocess.check_output(f"ping -n 1 {target_host}", shell=True)

    # Issue 7: Disabled TLS certificate verification (NET-001)
    health = requests.get("https://internal.example.local/health", verify=False)

    return {
        "result": result,
        "ping": ping_output.decode("utf-8", errors="ignore"),
        "upstream_status": health.status_code,
    }
