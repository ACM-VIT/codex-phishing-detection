# AI Phishing Mail Detector (Chrome Extension + FastAPI)

This repo contains a Chrome/Edge extension that analyzes Gmail messages using a local FastAPI backend.

- Backend: FastAPI (`main.py`)
- Frontend: Chrome/Edge extension in `utils/extension-stuff` (Manifest V3 content script + background service worker)

The extension injects a banner below the Gmail subject that classifies the email into four categories:

- 0 — Likely safe (green)
- 1 — Suspicious content (gray)
- 2 — Scam/Fraud risk (red)
- 3 — Malicious URL risk (red)

The backend returns label, confidence, phishing_probability, and timing. A fast dev mode is available to avoid large downloads during demos.

## Prerequisites

- Windows PowerShell (commands below are PowerShell-formatted)
- Python 3.9+ recommended

## 1) One-time setup

```powershell
# From the repo root after cloning
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## 2) Start the backend

Recommended for demos: use fast dev mode (no heavy model load).

### Option A — Fast dev mode (recommended)

```powershell
$env:PHISH_DEV = '1'
python .\main.py
```

- Server runs at http://127.0.0.1:8000
- Leave this terminal running while you use the extension

Quick check in a second PowerShell window:

```powershell
$body = '{"text":"Please verify your account: http://bad.link"}'
Invoke-RestMethod -Uri http://localhost:8000/predict -Method Post -ContentType 'application/json' -Body $body | ConvertTo-Json -Depth 5
```

### Option B — Real model (optional)

First time on a fresh machine can take a few minutes (downloads + large imports). You can pre-cache to speed it up:

```powershell
python -c "from transformers import AutoTokenizer, AutoModelForSequenceClassification; m='cybersectony/phishing-email-detection-distilbert_v2.4.1'; AutoTokenizer.from_pretrained(m); AutoModelForSequenceClassification.from_pretrained(m); print('HF model cached OK')"

Remove-Item Env:\PHISH_DEV -ErrorAction SilentlyContinue
python .\main.py
```

Verify:

```powershell
$body = '{"text":"We detected a suspicious login attempt. Confirm your account at http://bad.link"}'
Invoke-RestMethod -Uri http://localhost:8000/predict -Method Post -ContentType 'application/json' -Body $body | ConvertTo-Json -Depth 5
```

If port 8000 is busy:

```powershell
Get-NetTCPConnection -LocalPort 8000 | Select-Object State,OwningProcess,LocalAddress,LocalPort
Stop-Process -Id <OwningProcess> -Force
```

Health checks:

- http://localhost:8000/live → {"status":"ok"}
- http://localhost:8000/docs → OpenAPI UI

## 3) Load the Chrome/Edge extension

Load the unpacked extension from the correct folder:

1. Open chrome://extensions (or edge://extensions)
2. Enable Developer mode
3. Click “Load unpacked”
4. Select: `utils/extension-stuff`
5. Click “Reload” on the extension if needed
6. Open https://mail.google.com, then open any message

You should briefly see “Analyzing with AI…”, followed by a label-based banner with confidence and timing.

Notes:

- The extension uses a background service worker (`worker.js`) to call `http://localhost:8000/predict`, which avoids mixed-content/CORS problems on the Gmail page.
- Make sure the backend is running before opening Gmail.

## 4) Troubleshooting

- No banner in Gmail:
	- Reload the extension and refresh Gmail
	- Backend up? http://localhost:8000/live should return {"status":"ok"}
	- Gmail tab DevTools → Console for content script errors
	- chrome://extensions → your extension → “Service worker” → Inspect for background fetch errors
- Port already in use (WinError 10048): free the port (see commands above) and start again
- Mixed content/CORS errors: ensure you loaded `utils/extension-stuff` (not the legacy `extension/` folder)

## 5) What’s returned by the backend

Example (dev mode or real model will include these fields):

```json
{
	"label": "LABEL_2",
	"confidence": 0.87,
	"phishing_probability": 0.82,
	"ham_probability": 0.18,
	"phish_label": "LABEL_1",
	"ham_label": "LABEL_0",
	"is_phishing": true,
	"elapsed_ms": 142
}
```

## 6) Repo structure

- `main.py` — FastAPI server (supports fast dev mode via `PHISH_DEV=1`)
- `utils/extension-stuff/manifest.json` — extension manifest (MV3)
- `utils/extension-stuff/content.js` — Gmail DOM integration, banner rendering
- `utils/extension-stuff/worker.js` — background service worker proxy to backend
- `utils/extension-stuff/styles.css` — banner styles

## 7) Demo flow checklist

1. Create venv, install deps (once)
2. Start backend in dev mode
3. Load the unpacked extension from `utils/extension-stuff`
4. Open Gmail → open a message → see the banner
5. Optional: switch to real model after the demo
