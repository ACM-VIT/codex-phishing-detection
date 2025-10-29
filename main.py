from fastapi import FastAPI
from fastapi.responses import RedirectResponse, JSONResponse
from pydantic import BaseModel
from transformers import pipeline

app = FastAPI(title="PhishDetect (RoBERTa)")


print("Loading phishing detection model...")
# https://huggingface.co/cybersectony/phishing-email-detection-distilbert_v2.4.1
model = pipeline(
    "text-classification",
    model="cybersectony/phishing-email-detection-distilbert_v2.4.1",
)

class EmailInput(BaseModel):
    text: str

#GO OVER THIS IN THE MORNING START
@app.get("/", include_in_schema=False)
def root():
    # Redirect root to the interactive API docs instead of returning 404
    return RedirectResponse(url="/docs")

@app.get("/health", include_in_schema=False)
def health():
    return JSONResponse({"status": "ok"})
#END GO OVER THIS IN THE MORNING
@app.post("/predict")
def predict(email: EmailInput):
    result = model(email.text)[0]
    return {
        "label": result["label"],
        "confidence": round(result["score"], 3)
    }
