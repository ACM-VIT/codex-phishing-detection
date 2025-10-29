from fastapi import FastAPI
from pydantic import BaseModel
from transformers import pipeline

app = FastAPI(title="PhishDetect (RoBERTa)")


print("Loading phishing detection model...")
model = pipeline("text-classification", model="microsoft/roberta-base-phishing-detection")

class EmailInput(BaseModel):
    text: str

@app.post("/predict")
def predict(email: EmailInput):
    result = model(email.text)[0]
    return {
        "label": result["label"],
        "confidence": round(result["score"], 3)
    }
