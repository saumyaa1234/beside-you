# beside-you
# Beside You — Safe Internet, AI Protection & Voice Companion

**Beside You** is a calm, voice-first AI companion and unified safety workspace built so older adults and people with motor or visual disabilities never have to guess online alone.

It brings together real-time phishing link defense, neural deepfake detection, multi-region news fact-checking, conversational voice control, and tremor-smoothing cursor accessibility on **one high-contrast screen with zero hidden menus**.

## 🌐 Live Demo (No Download Required)

Don't want to download or set anything up locally? Use the live web app directly in your browser:

👉 **[Open Beside You Live]([https://jn6s85pl-fastapi-beside-you.htz-nuern-test-2.websson.cloud/?_gate_code=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJfZ2MiOjEsImdhdGVfdXNlcl9pZCI6MTI1NSwiZ2F0ZV9zZXJ2aWNlIjoiam42czg1cGwtZmFzdGFwaS1iZXNpZGUteW91IiwiZXhwIjoxNzk2ODU4NjYwfQ.a6M6yWCav_XqwtBLZw3b-AxFHM7x9FRYEPaVcDuMhwo](https://iwkn6dwf-fastapi-beside-you.htz-nuern-test-2.websson.cloud/?_gate_code=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJfZ2MiOjEsImdhdGVfdXNlcl9pZCI6MTI1NSwiZ2F0ZV9zZXJ2aWNlIjoiaXdrbjZkd2YtZmFzdGFwaS1iZXNpZGUteW91IiwiZXhwIjoxNzk2OTAwMjIyfQ.AAVJCD-tWIzpzNpoGHriDHpHglag2E_gXCrc7fxWO9s))**[cite: 4]

*(Note: AI chat responses require running locally with Ollama `qwen3:4b`, while phishing link scanning, deepfake image detection, and security feeds work directly on the live link.)*
---

## Core Features & How AI Is Used

1. **Local Phishing Detection AI (`Second Cursor` ONNX Engine)**
   - Extracts the registrable domain (`eTLD+1`) and computes **26 hostname signals** (character entropy, vowel/consonant ratios, punycode `xn--`, raw IP checks, brand impersonation, and TLD risk).
   - Runs a local Gradient Boosting **ONNX model** (`ml/artifacts/model.onnx`, trained on the PhiUSIIL dataset) via `onnxruntime` in milliseconds with **99.0% block precision**, a **0.25% false positive rate**, and **zero cloud tracking**.

2. **Dual-Pass Deepfake & AI Photo Detector (`Vision Transformer` + `OpenCV`)**
   - Combines **OpenCV Haar Cascade** face detection and cropping with a pretrained **Vision Transformer (`prithivMLmods/Deep-Fake-Detector-v2-Model`)**.
   - Scans both the full image and the zoomed-in face region so small profile avatars cannot hide subtle face-swap seams, returning clear **Green / Orange / Red** authenticity guidance.

3. **Conversational Voice & Accessibility Companion (`Ollama Qwen3:4b` + `Web Speech API`)**
   - Pairs browser-native Speech-to-Text and Text-to-Speech (`0.92x` calm speaking rate) with a local **Qwen3:4b LLM** (via Ollama) maintaining short-term dialogue memory.
   - Supports hands-free UI commands such as *"Male voice"*, *"Female voice"*, *"Dark mode"*, *"Light mode"*, *"Steady cursor"*, and *"Open WhatsApp"*.

4. **Multi-Region Message, Link & Scam Fact-Checker**
   - Queries five regional news and reference feeds in parallel (**BBC News, The Guardian, Reuters, The Hindu, Indian Express, Times of India, The Daily Star, NCERT, Britannica, Banglapedia**) alongside fact-checkers (**PIB Fact Check, Alt News, Rumor Scanner, BOOM, Full Fact, Snopes**).
   - Detects urgent OTP/KYC bank traps and viral WhatsApp forward myths, synthesizing plain-English traffic-light verdicts read aloud automatically.

5. **Motor & Visual Accessibility Suite + Link Shield Dashboard**
   - **Steady Cursor Guide:** Real-time exponential smoothing (`0.22` easing factor) filters out involuntary hand tremor.
   - **High-Visibility Pointers:** Shiny glitter cursor trail or a custom **68px family-photo cursor ring** so users never lose their pointer.
   - **Link Shield Dashboard (`/extension/`):** Interactive Chrome MV3 extension dashboard displaying live safety counters, a Safe URL Sandbox, and a *Trusted Circle* whitelist.

---

## Project Structure

```text
beside-you/
├── app.py                        # FastAPI multi-agent backend & API routes
├── templates/
│   └── index.html                # Single-screen accessible UI & cursor physics
├── static/
│   └── second-cursor-preview.png # Link Shield Dashboard preview asset
├── ml/
│   ├── features.py               # 26-feature URL & domain extractor (eTLD+1)
│   └── artifacts/
│       ├── model.onnx            # Trained Gradient Boosting phishing classifier
│       └── feature_config.json   # Feature & brand impersonation configuration
├── extension/                    # Second Cursor Chrome MV3 extension & dashboard
└── README.md
```

---

## Quick Start

### 1. Install Dependencies
```bash
pip install fastapi uvicorn onnxruntime transformers torch torchvision opencv-python-headless pillow feedparser requests ollama
```

### 2. Start Local LLM (Optional — for Conversational Companion)
```bash
ollama pull qwen3:4b
ollama serve
```

### 3. Run the Application
```bash
python -m uvicorn app:app --reload
```
Open **`http://127.0.0.1:8000`** in Chrome or Edge (recommended for Web Speech voice input).

---

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the single-page **Beside You** accessible workspace |
| `POST` | `/api/check-text` | Scans messages/forwards for phishing links (ONNX), scam patterns, and news/fact-check evidence |
| `POST` | `/api/check-url` | Direct URL risk scoring via the Second Cursor ONNX phishing detector |
| `POST` | `/api/check-media` | Dual-pass Vision Transformer + OpenCV face-crop deepfake photo analysis |
| `POST` | `/api/chat` | Conversational companion & hands-free voice accessibility command router |
| `GET` | `/extension/` | Opens the interactive **Second Cursor Link Shield Dashboard** |
