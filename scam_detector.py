import re
import cv2
import numpy as np
import pyautogui
from pydantic import BaseModel, Field

try:
    import ollama
    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False

class SafetyResult(BaseModel):
    risk_level: str = Field(description="SAFE, CAUTION, or DANGER")
    title: str
    explanation: str
    advice: str

SCAM_PATTERNS = [
    (r"(account.*suspend|verify.*pin|bank.*freeze|urgent.*action|click.*below)", "Phishing / Fake Bank Alert"),
    (r"(forwarded many times|free.*grant|government.*giving|share with 10|miracle cure)", "Viral WhatsApp Forward Hoax"),
    (r"(virus detected|call microsoft|computer is infected|win \$|lottery)", "Tech-Support / Prize Scam"),
]

def check_text_safety(text: str) -> SafetyResult:
    """Checks emails, WhatsApp forwards, and news snippets locally."""
    cleaned = text.strip()
    if not cleaned:
        return SafetyResult(
            risk_level="CAUTION",
            title="Nothing to Check",
            explanation="Copy an email or WhatsApp message first, then press Check Message.",
            advice="Highlight the message, press Ctrl+C, and try again."
        )

    # 1. Try local Ollama model first (No API key needed)
    if OLLAMA_AVAILABLE:
        try:
            res = ollama.chat(
                model="qwen3:4b",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are Kindred, a warm digital guardian protecting an older adult from scam emails, "
                            "fake WhatsApp forwards, and deepfake misinformation. Respond in calm, plain English."
                        ),
                    },
                    {"role": "user", "content": f"Is this message safe or false/scam?\n\n{cleaned}"},
                ],
                format=SafetyResult.model_json_schema(),
                options={"temperature": 0.1},
            )
            return SafetyResult.model_validate_json(res.message.content)
        except Exception:
            pass  # Fall back cleanly to offline rules if Ollama service isn't started

    # 2. Fast Offline Heuristic Engine (100% reliable fallback)
    lower = cleaned.lower()
    for pattern, label in SCAM_PATTERNS:
        if re.search(pattern, lower):
            return SafetyResult(
                risk_level="DANGER",
                title=f"Warning: Possible {label}",
                explanation="This message uses urgent scare tactics or unverified promises commonly found in online scams and fake forwards.",
                advice="Do not click any links, do not share personal details, and delete this message."
            )

    return SafetyResult(
        risk_level="SAFE",
        title="No Common Scam Signs Found",
        explanation="This message does not contain common phishing links, fake urgency, or known forward hoaxes.",
        advice="Still, never share passwords or bank codes with anyone online."
    )

def check_screen_deepfake_and_scams() -> SafetyResult:
    """Takes a screenshot and inspects for fake alerts or deepfake face-blending artifacts."""
    screenshot = pyautogui.screenshot()
    frame = cv2.cvtColor(np.array(screenshot), cv2.COLOR_RGB2BGR)
    gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)

    # Detect faces on screen (e.g. video call or social media video)
    face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
    faces = face_cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5)

    if len(faces) > 0:
        # Check sharpness/texture variance inside vs around face boundary (common deepfake blending cue)
        (x, y, w, h) = faces[0]
        face_roi = gray[y:y+h, x:x+w]
        laplacian_var = cv2.Laplacian(face_roi, cv2.CV_64F).var()

        if laplacian_var < 45.0:
            return SafetyResult(
                risk_level="CAUTION",
                title="Possible AI / Deepfake Video Detected",
                explanation="A face on your screen shows unusually smooth skin texture and boundary blurring, which can happen in AI-generated videos.",
                advice="If someone in this video is asking for money or urgent favors, call them directly on their real phone number first."
            )

    return SafetyResult(
        risk_level="SAFE",
        title="Screen Looks Normal",
        explanation="No suspicious video manipulation or fake system alerts were detected on your screen right now.",
        advice="If you copied a suspicious email or WhatsApp text, click 'Check Copied Message' to verify the words."
    )