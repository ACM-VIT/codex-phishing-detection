from fastapi import FastAPI
from pydantic import BaseModel
from transformers import pipeline

app = FastAPI(title="PhishDetect (RoBERTa)")


print("Loading phishing detection model...")
# Use a public Hugging Face model for phishing email detection.
# The previous model id 'microsoft/roberta-base-phishing-detection' is private/non-existent.
# Reference: https://huggingface.co/cybersectony/phishing-email-detection-distilbert_v2.4.1
model = pipeline(
    "text-classification",
    model="cybersectony/phishing-email-detection-distilbert_v2.4.1",
)

class EmailInput(BaseModel):
    text: str

@app.post("/predict")
def predict(email: EmailInput):
    result = model(email.text)[0]
    return {
        "label": result["label"],
        "confidence": round(result["score"], 3)
    }
