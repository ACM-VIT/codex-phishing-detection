function getEmailBody() {
  const emailElement = document.querySelector('.a3s'); 
  return emailElement ? emailElement.innerText : '';
}

function checkPhishing(text) {
  fetch("http://localhost:8000/predict", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text }),
  })
    .then((res) => res.json())
    .then((data) => {
      console.log("Phishing detection result:", data);
      if (data.label.toLowerCase().includes("phish") && data.confidence > 0.8) {
        alert("⚠️ Warning: This email may be a phishing attempt!");
      }
    })
    .catch((err) => console.error("Error calling API:", err));
}

// example trigger
setTimeout(() => {
  const text = getEmailBody();
  if (text) checkPhishing(text);
}, 2000);
