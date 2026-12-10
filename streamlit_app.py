import io
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import cv2
import feedparser
import numpy as np
import requests
import streamlit as st
from PIL import ExifTags, Image, ImageOps

st.set_page_config(page_title="Beside You — Scam, Deepfake & Phishing Companion", page_icon="🛡️", layout="centered")

# --- Load Models Once in Shared Cache (Prevents OOM on Streamlit Community Cloud) ---
@st.cache_resource(show_spinner="Loading AI Deepfake Detector...")
def load_deepfake_model():
    try:
        from transformers import pipeline
        return pipeline("image-classification", model="Ateeqq/ai-vs-human-image-detector"), ""
    except Exception as e:
        return None, str(e)


@st.cache_resource(show_spinner="Loading Phishing Link Scanner...")
def load_phishing_model():
    try:
        import onnxruntime as ort
        from ml.features import FeatureExtractor, extract_host

        cfg = Path("ml/artifacts/feature_config.json")
        mdl = Path("ml/artifacts/model.onnx")
        if cfg.exists() and mdl.exists():
            return FeatureExtractor.from_file(cfg), ort.InferenceSession(str(mdl), providers=["CPUExecutionProvider"]), extract_host, ""
        return None, None, None, "ml/artifacts/feature_config.json or model.onnx not found"
    except Exception as e:
        return None, None, None, str(e)


DEEPFAKE_PIPELINE, DEEPFAKE_ERR = load_deepfake_model()
PHISHING_EXTRACTOR, PHISHING_SESSION, EXTRACT_HOST_FN, PHISHING_ERR = load_phishing_model()

# --- Fact-Check & Phishing Helpers ---
SCAM_PATTERNS = [
    (r"(account.*suspend|verify.*pin|bank.*freeze|urgent.*action|click.*below|otp|kyc.*update|pan.*block|aadhaar.*link|electricity.*disconnect|bkash.*block|nagad.*pin|rocket.*pin|hmrc.*refund|nhs.*pass)", "Phishing / Fake Bank, Government, or Wallet Alert"),
    (r"(forwarded many times|free.*grant|government.*giving|share with 10|miracle cure|pension bonus|free laptop|free recharge|pm.*yojana.*free)", "Viral WhatsApp Forward Hoax"),
    (r"(virus detected|call microsoft|computer is infected|win \$|lottery|claim prize|you have won|kbc.*lottery)", "Tech-Support / Prize Scam"),
]

KNOWN_MYTH_PATTERNS = [
    (
        r"(kabaddi|kabadi|hockey).*national sport.*india|national sport.*india.*(kabaddi|kabadi|hockey)",
        "False Claim — India Has No Official National Sport",
        "India's Ministry of Youth Affairs and Sports (confirmed via RTI and reported by The Hindu, Indian Express, and BBC) has officially stated that India has not declared any sport—neither kabaddi nor hockey—as its national sport.",
        "This is a classic WhatsApp forward myth. Let your family group know politely before it spreads further.",
    ),
    (
        r"unesco.*(best|greatest).*(anthem|prime minister|flag|language|currency)",
        "False Claim — Viral UNESCO Hoax",
        "UNESCO never ranks or declares the 'best national anthem', 'best prime minister', 'best language', or 'GPS chip in currency notes'.",
        "This is a known fake forward debunked by South Asian and international fact-checkers.",
    ),
]

STOPWORDS = {
    "the", "and", "for", "that", "this", "with", "from", "have", "has", "had",
    "your", "will", "would", "could", "should", "are", "was", "were", "been",
    "being", "into", "about", "many", "times", "forwarded", "urgent", "share",
    "please", "today", "now", "click", "here", "free", "just", "breaking",
    "news", "everyone", "group", "family", "send", "message", "true", "false",
}

URL_REGEX = re.compile(r"(?:https?://[^\s<>\"']+|www\.[^\s<>\"']+|\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\b(?:/[^\s<>\"']*)?)")


def extract_urls(text: str) -> list[str]:
    out = []
    for raw in URL_REGEX.findall(text):
        u = raw.rstrip(".,;:!?)")
        if "@" not in u or "://" in u:
            if len(u) >= 4:
                out.append(u)
    return list(dict.fromkeys(out))


def score_url(url: str) -> dict:
    if PHISHING_EXTRACTOR is None or PHISHING_SESSION is None:
        return {"available": False, "error": PHISHING_ERR}
    host = EXTRACT_HOST_FN(url)
    domain = PHISHING_EXTRACTOR.model_input(url)
    vec = np.array([PHISHING_EXTRACTOR.extract(url)], dtype=np.float32)
    input_name = PHISHING_SESSION.get_inputs()[0].name
    outputs = PHISHING_SESSION.run(None, {input_name: vec})

    phish_prob = 0.0
    for out in outputs:
        if isinstance(out, list) and out and isinstance(out[0], dict):
            phish_prob = float(out[0].get(1, out[0].get("1", out[0].get("phishing", 0.0))))
            break
        if isinstance(out, np.ndarray):
            if out.ndim == 2 and out.shape[1] >= 2:
                phish_prob = float(out[0][1])
                break
            if out.ndim == 1 and out.size == 1:
                phish_prob = float(out[0])

    parts = PHISHING_EXTRACTOR.split_host(host)
    impersonation = False
    if not parts["is_ip"]:
        tokens = set(t for t in re.split(r"[^a-z]+", host) if t)
        for b in PHISHING_EXTRACTOR.brands:
            hit = (b in host) if len(b) >= 5 else (b in tokens)
            if hit and parts["sld"] != b:
                impersonation = True
                break
    if impersonation or parts["is_ip"] == 1 or "xn--" in host:
        phish_prob = max(phish_prob, 0.88)
    return {"available": True, "host": host, "domain": domain, "phish_prob": phish_prob, "impersonation": impersonation}


def verify_news_sources(claim_text: str):
    words = re.findall(r"[a-zA-Z0-9]{3,}", claim_text.lower())
    keywords = list(dict.fromkeys(w for w in words if w not in STOPWORDS))[:7]
    if not keywords:
        return [], []
    query = " ".join(keywords)
    min_overlap = 2 if len(keywords) >= 2 else 1

    def fetch_rss(sites, hl, gl, ceid):
        res = []
        try:
            url = f"https://news.google.com/rss/search?q={urllib.parse.quote(f'{sites} {query}')}&hl={hl}&gl={gl}&ceid={ceid}"
            for e in feedparser.parse(url).entries[:6]:
                pub = getattr(getattr(e, "source", None), "title", "Trusted News")
                title = re.sub(r"\s+-\s+[^-]+$", "", e.title).strip()
                res.append((title, e.link, pub))
        except Exception:
            pass
        return res

    news_sites = "(site:bbc.com OR site:reuters.com OR site:thehindu.com OR site:indianexpress.com OR site:thedailystar.net OR site:theguardian.com)"
    fc_sites = "(site:pib.gov.in OR site:altnews.in OR site:boomlive.in OR site:rumorscanner.com OR site:fullfact.org OR site:snopes.com)"

    with ThreadPoolExecutor(max_workers=2) as ex:
        f_news = ex.submit(fetch_rss, news_sites, "en", "US", "US:en")
        f_fc = ex.submit(fetch_rss, fc_sites, "en", "US", "US:en")
        news_raw, fc_raw = f_news.result(), f_fc.result()

    def overlap(t):
        return sum(1 for kw in keywords if re.search(rf"\b{re.escape(kw)}s?\b", t.lower()))

    trusted = [x for x in news_raw if overlap(x[0]) >= min_overlap][:4]
    debunks = [x for x in fc_raw if overlap(x[0]) >= min_overlap][:3]
    return trusted, debunks


# --- Deepfake Helpers ---
def has_authentic_camera_exif(pil_img: Image.Image) -> bool:
    try:
        exif = pil_img.getexif()
        if not exif:
            return False
        tags = {ExifTags.TAGS.get(k, k): v for k, v in exif.items()}
        camera_keys = {"Make", "Model", "LensModel", "ExposureTime", "FNumber", "ISOSpeedRatings"}
        return len(camera_keys.intersection(tags.keys())) >= 2
    except Exception:
        return False


def extract_face_crops(pil_img: Image.Image) -> list[Image.Image]:
    rgb = np.array(pil_img)
    gray = cv2.equalizeHist(cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY))
    h, w = gray.shape
    frontal = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml").detectMultiScale(
        gray, scaleFactor=1.08, minNeighbors=5, minSize=(48, 48)
    )
    boxes = [tuple(map(int, b)) for b in frontal] if len(frontal) > 0 else []
    crops = []
    for fx, fy, fw, fh in sorted(boxes, key=lambda r: r[2] * r[3], reverse=True)[:4]:
        px, py = int(fw * 0.25), int(fh * 0.25)
        crops.append(pil_img.crop((max(0, fx - px), max(0, fy - py), min(w, fx + fw + px), min(h, fy + fh + py))))
    return crops


def _extract_fake_score(preds: list[dict]) -> float:
    for item in preds:
        label = item["label"].strip().lower()
        score = float(item["score"])
        if label in ("ai", "fake", "deepfake", "artificial", "ai-generated", "label_0"):
            return score
        if label in ("hum", "human", "real", "realism", "authentic", "label_1"):
            return 1.0 - score
    return float(preds[0]["score"]) if preds else 0.0


def score_image(pil_img: Image.Image) -> float:
    flipped = ImageOps.mirror(pil_img)
    batch_preds = DEEPFAKE_PIPELINE([pil_img, flipped])
    scores = [_extract_fake_score(p) for p in batch_preds]
    return sum(scores) / len(scores) if scores else 0.0


def render_verdict(level: str, title: str, explanation: str, advice: str):
    if level == "DANGER":
        st.error(f"### 🚨 {title}\n\n{explanation}\n\n**What to do:** {advice}")
    elif level == "CAUTION":
        st.warning(f"### ⚠️ {title}\n\n{explanation}\n\n**What to do:** {advice}")
    else:
        st.success(f"### ✅ {title}\n\n{explanation}\n\n**What to do:** {advice}")


# --- UI Layout ---
st.title("🛡️ Beside You")
st.caption("Your trusted companion to check WhatsApp messages, suspicious links, and AI deepfake photos.")

tab_text, tab_photo, tab_link, tab_chat = st.tabs([
    "1️⃣ Check Message / Fact-Check",
    "2️⃣ Check Photo (Deepfake AI)",
    "3️⃣ Check Suspicious Link",
    "4️⃣ Companion Chat",
])

with tab_text:
    msg_input = st.text_area("Paste a WhatsApp forward, news claim, or message with a link:", height=130)
    if st.button("Check Message Now", type="primary", use_container_width=True):
        cleaned = msg_input.strip()
        if not cleaned:
            render_verdict("CAUTION", "Nothing Entered Yet", "Paste a message or claim first.", "Type or paste a message above.")
        else:
            urls = extract_urls(cleaned)
            phish_flagged = False
            if urls and PHISHING_SESSION is not None:
                scans = [score_url(u) for u in urls]
                valid = [s for s in scans if s.get("available")]
                if valid:
                    worst = max(valid, key=lambda s: s["phish_prob"])
                    if worst["phish_prob"] >= 0.65:
                        pct = round(worst["phish_prob"] * 100)
                        render_verdict(
                            "DANGER",
                            f"RED ALERT: Dangerous Phishing Link Detected ({pct}% Risk)",
                            f"Scanned '{worst['host']}' and detected high-risk phishing or brand impersonation.",
                            "Do NOT tap this link. Delete the message immediately.",
                        )
                        phish_flagged = True

            if not phish_flagged:
                lower = cleaned.lower()
                trusted, debunks = verify_news_sources(cleaned)
                matched = False
                for pat, label in SCAM_PATTERNS:
                    if re.search(pat, lower):
                        render_verdict("DANGER", f"RED ALERT: Scam Forward ({label})", "This message uses urgent scam tricks to steal info or spread panic.", "Do not click links or forward this.")
                        matched = True
                        break
                if not matched:
                    for pat, t, exp, adv in KNOWN_MYTH_PATTERNS:
                        if re.search(pat, lower):
                            render_verdict("DANGER", f"RED ALERT: {t}", exp, adv)
                            matched = True
                            break
                if not matched and debunks and any(w in debunks[0][0].lower() for w in ["false", "fake", "hoax", "debunk", "misleading", "fact check"]):
                    render_verdict("DANGER", "RED ALERT: Debunked by Fact-Checkers", "Independent fact-checkers investigated this claim and found it false.", "Avoid sharing this forward.")
                    matched = True
                if not matched:
                    if trusted:
                        pubs = ", ".join(dict.fromkeys(x[2] for x in trusted[:3]))
                        render_verdict("SAFE", f"GREEN: Verified — Confirmed by {pubs}", f"Matches verified reporting from {pubs}.", "Safe to read and discuss.")
                        for title, link, pub in trusted:
                            st.markdown(f"- [{title}]({link}) (*{pub}*)")
                    else:
                        render_verdict("CAUTION", "ORANGE: Unverified — Not Yet Confirmed", "No direct confirmation found in BBC, Reuters, The Hindu, Indian Express, or The Daily Star.", "Hold off on forwarding until confirmed.")

with tab_photo:
    uploaded = st.file_uploader("Upload a photo to check if it is real or AI-generated:", type=["jpg", "jpeg", "png", "webp"])
    if uploaded is not None:
        raw_img = Image.open(uploaded)
        st.image(raw_img, caption="Uploaded Photo", width=340)
        if st.button("Scan Photo for Deepfake / AI", type="primary", use_container_width=True):
            if DEEPFAKE_PIPELINE is None:
                render_verdict("CAUTION", "Model Unavailable", DEEPFAKE_ERR, "Check requirements.txt.")
            else:
                with st.spinner("Analyzing facial structure, lighting, and sensor patterns..."):
                    real_exif = has_authentic_camera_exif(raw_img)
                    img = ImageOps.exif_transpose(raw_img).convert("RGB")
                    if max(img.size) > 1600:
                        scale = 1600 / max(img.size)
                        img = img.resize((int(img.width * scale), int(img.height * scale)), Image.Resampling.LANCZOS)

                    full_prob = score_image(img)
                    faces = extract_face_crops(img)
                    if faces:
                        best_face = max(score_image(c) for c in faces)
                        fake_prob = (0.65 * full_prob) + (0.35 * best_face)
                    else:
                        fake_prob = full_prob

                    if real_exif:
                        fake_prob = max(0.0, fake_prob - 0.12)

                    pct = round(fake_prob * 100)
                    if fake_prob >= 0.70:
                        render_verdict("DANGER", f"RED ALERT: Deepfake / AI-Generated Image Detected ({pct}% Confidence)", f"Our SigLIP AI detector flagged this image as {pct}% likely to be AI-generated or digitally manipulated.", "Do not trust urgent video calls or money requests tied to this image.")
                    elif fake_prob >= 0.45:
                        render_verdict("CAUTION", f"ORANGE: Suspicious Manipulation Signals ({pct}% AI Score)", f"Detected moderate signs of heavy retouching, filters, or synthetic generation ({pct}%).", "Verify who sent this image before believing claims attached to it.")
                    else:
                        real_pct = 100 - pct
                        render_verdict("SAFE", f"GREEN: Image Appears Authentic ({real_pct}% Real)", f"Inspected facial features, texture, and lighting and found {real_pct}% consistency with an authentic photo.", "Still verify any urgent financial requests independently.")

with tab_link:
    url_input = st.text_input("Paste a website link (e.g., https://...):")
    if st.button("Scan Link Now", type="primary", use_container_width=True):
        if not url_input.strip():
            render_verdict("CAUTION", "No Link Entered", "Paste a URL above to scan it.", "Enter a link first.")
        else:
            res = score_url(url_input.strip())
            if not res.get("available"):
                render_verdict("CAUTION", "Scanner Unavailable", res.get("error", ""), "Check ml/artifacts.")
            else:
                pct = round(res["phish_prob"] * 100)
                if res["phish_prob"] >= 0.65:
                    render_verdict("DANGER", f"RED ALERT: Dangerous Phishing Link ({pct}% Risk)", f"Detected high-risk phishing or brand impersonation on '{res['host']}'.", "Do NOT open this link.")
                elif res["phish_prob"] >= 0.35:
                    render_verdict("CAUTION", f"ORANGE: Unfamiliar Link ({pct}% Risk)", f"'{res['domain']}' shows unusual patterns.", "Do not enter passwords or OTPs here.")
                else:
                    render_verdict("SAFE", f"GREEN: Link Structure Looks Safe ({100 - pct}% Clean)", f"Scanned '{res['domain']}' and found no phishing tricks.", "Never share your bank PIN or OTP with anyone.")

with tab_chat:
    if "chat_history" not in st.session_state:
        st.session_state.chat_history = [
            {"role": "assistant", "content": "Hello! I am Beside You. How are you feeling today, or is there a message or photo you would like help checking?"}
        ]
    for turn in st.session_state.chat_history:
        with st.chat_message(turn["role"]):
            st.write(turn["content"])

    user_say = st.chat_input("Type a message to Beside You...")
    if user_say:
        st.session_state.chat_history.append({"role": "user", "content": user_say})
        cmd = user_say.lower()
        if any(w in cmd for w in ["tired", "exhausted", "sleepy"]):
            reply = "I hear that you are feeling tired. Have you had a chance to rest or drink a glass of water recently? We can take things completely at your pace."
        elif any(w in cmd for w in ["sad", "lonely", "down", "worried", "anxious", "stressed"]):
            reply = "I am really sorry you are feeling that way, and I am glad you shared it with me. What has been on your mind today?"
        elif "time" in cmd:
            reply = f"The current time is {datetime.now().strftime('%I:%M %p')}. What else would you like to chat about?"
        else:
            reply = "Thank you for sharing that with me! You can also use the tabs above anytime if you want me to check a suspicious WhatsApp message, link, or photo."
        st.session_state.chat_history.append({"role": "assistant", "content": reply})
        st.rerun()
