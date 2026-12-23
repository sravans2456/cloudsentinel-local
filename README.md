# CloudSentinel Local

A secure-sharing lab for two synthetic organizations. The browser classifies files and encrypts their contents. A FastAPI application manages sessions, grants and audit records in SQLite. Three local HTTP services store replicated ciphertext in separate directories.

## Run the lab

Use Python 3.12 and Node 22 or newer. From the project root, run these PowerShell commands.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:PYTHON = (Resolve-Path .\.venv\Scripts\python.exe).Path
node tests/acceptance.mjs
& $env:PYTHON -m tests.evaluate
& $env:PYTHON run.py --open
~~~

The acceptance script starts its own disposable lab. Run it before starting the manual demo. Keep ports 4200 and 4211 through 4213 available. For a manual exercise, use two browser profiles with separate demo identities. Share the synthetic referral from examples, verify access, then type A and Enter in the launcher to stop the primary replica. Download again and inspect the fallback event. Type A again to restore service. Type QUIT to shut down.

## Results and limitations

All 13 acceptance groups passed locally on Windows using Python 3.12 and Node 24. They cover MFA, classification, replication, access denial, authenticated decryption, failover, degraded uploads, corrupted replicas, expiry and revocation, MFA replay, burst limits, audit integrity and session expiry. The synthetic anomaly evaluation identified 107 of 160 unusual cases and flagged 20 of 400 ordinary cases.

This edition runs three HTTP services in separate threads of one process. Shutting down a service exercises replica failover. The replicas share a machine and process, so these results cannot establish resilience to host failure. Use synthetic records only. The sample classifier and local identity system are intended for demonstrations. PDF.js licensing is included in frontend/vendor.
