from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse, JSONResponse
from pydantic import BaseModel
from transformers import pipeline
from fastapi.middleware.cors import CORSMiddleware
from time import perf_counter

app = FastAPI(title="PhishDetect (RoBERTa)")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Identify label mapping once at startup
print("Loading phishing detection model...")
model = pipeline(
    "text-classification",
    model="cybersectony/phishing-email-detection-distilbert_v2.4.1",
)

# Derive label names from the model config
try:
    id2label = getattr(model.model.config, "id2label", {}) or {}
except Exception:
    id2label = {}
labels = [id2label.get(i, f"LABEL_{i}") for i in range(len(id2label))] or ["LABEL_0", "LABEL_1"]

def detect_phish_label(labels_list):
    # Pick the label that contains "phish" if present; default to LABEL_1
    for lbl in labels_list:
        if "phish" in lbl.lower():
            return lbl
    return "LABEL_1"

PHISH_LABEL = detect_phish_label(labels)
HAM_LABEL = next((l for l in labels if l != PHISH_LABEL), "LABEL_0")
PHISH_THRESHOLD = 0.90  # adjust if too sensitive

print(f"[startup] labels={labels} → PHISH_LABEL={PHISH_LABEL}, HAM_LABEL={HAM_LABEL}")

class EmailInput(BaseModel):
    text: str

@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/docs")

@app.get("/health", include_in_schema=False)
def health():
    return JSONResponse({"status": "ok"})

@app.post("/predict")
def predict(email: EmailInput):
    try:
        start = perf_counter()
        # Get all scores to compute phishing probability explicitly
        scores = model(email.text, return_all_scores=True)[0]  # list[ {label, score}, ... ]
        by_label = {s["label"]: float(s["score"]) for s in scores}
        phish_prob = by_label.get(PHISH_LABEL, 0.0)
        ham_prob = by_label.get(HAM_LABEL, 1.0 - phish_prob)

        # Also keep top class for debugging/back-compat
        top = max(scores, key=lambda s: s["score"])
        elapsed_ms = int((perf_counter() - start) * 1000)

        return {
            "label": top["label"],
            "confidence": float(top["score"]),  # top-class prob (not used by UI)
            "phishing_probability": phish_prob,
            "ham_probability": ham_prob,
            "phish_label": PHISH_LABEL,
            "ham_label": HAM_LABEL,
            "is_phishing": phish_prob >= PHISH_THRESHOLD,
            "elapsed_ms": elapsed_ms,
        }
    except Exception as e:
        print(f"[predict] ERROR: {e}")
        raise HTTPException(status_code=500, detail=str(e))