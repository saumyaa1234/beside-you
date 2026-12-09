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
from fastapi import FastAPI, File, Form, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from PIL import ExifTags, Image, ImageOps
from pydantic import BaseModel

try:
    import ollama
    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False

# Load SigLIP AI-vs-Human Image Detector (~372 MB, trained on modern AI + real photos)
DEEPFAKE_PIPELINE = None
DEEPFAKE_LOAD_ERROR = ""
try:
    from transformers import pipeline
    print("Loading neural AI-vs-Real detector (Ateeqq/ai-vs-human-image-detector)...")
    DEEPFAKE_PIPELINE = pipeline(
        "image-classification",
        model="Ateeqq/ai-vs-human-image-detector",
    )
    print("Neural AI-vs-Real detector loaded successfully!")
except Exception as e:
    DEEPFAKE_LOAD_ERROR = str(e)
    print(f"WARNING: Could not load neural deepfake model: {DEEPFAKE_LOAD_ERROR}")

# Load Second Cursor ONNX Phishing Link Detector (ml/features.py + ml/artifacts/model.onnx)
PHISHING_EXTRACTOR = None
PHISHING_SESSION = None
PHISHING_LOAD_ERROR = ""
try:
    import onnxruntime as ort
    from ml.features import FeatureExtractor, extract_host

    _config_path = Path("ml/artifacts/feature_config.json")
    _model_path = Path("ml/artifacts/model.onnx")
    if _config_path.exists() and _model_path.exists():
        PHISHING_EXTRACTOR = FeatureExtractor.from_file(_config_path)
        PHISHING_SESSION = ort.InferenceSession(str(_model_path), providers=["CPUExecutionProvider"])
        print("Second Cursor ONNX phishing link detector loaded successfully!")
    else:
        PHISHING_LOAD_ERROR = "ml/artifacts/feature_config.json or model.onnx not found"
except Exception as e:
    PHISHING_LOAD_ERROR = str(e)
    print(f"WARNING: Could not load Second Cursor phishing detector: {PHISHING_LOAD_ERROR}")

app = FastAPI(title="Beside You — Trusted Scam, Deepfake, Phishing & Voice Companion")

if Path("static").exists():
    app.mount("/static", StaticFiles(directory="static"), name="static")

if Path("extension").exists():
    app.mount("/extension", StaticFiles(directory="extension", html=True), name="extension")


class NewsSource(BaseModel):
    title: str
    link: str
    publisher: str


class Verdict(BaseModel):
    risk_level: str  # SAFE (Green), CAUTION (Orange), or DANGER (Red)
    title: str
    explanation: str
    advice: str
    sources: list[NewsSource] = []


class UrlCheckRequest(BaseModel):
    url: str


class ChatTurn(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    message: str
    history: list[ChatTurn] = []


class ChatResponse(BaseModel):
    title: str
    reply: str
    action: str = "none"


SCAM_PATTERNS = [
    (
        r"(account.*suspend|verify.*pin|bank.*freeze|urgent.*action|click.*below|otp|kyc.*update|pan.*block|aadhaar.*link|electricity.*disconnect|bkash.*block|nagad.*pin|rocket.*pin|hmrc.*refund|nhs.*pass)",
        "Phishing / Fake Bank, Government, or Wallet Alert",
    ),
    (
        r"(forwarded many times|free.*grant|government.*giving|share with 10|miracle cure|pension bonus|free laptop|free recharge|pm.*yojana.*free)",
        "Viral WhatsApp Forward Hoax",
    ),
    (
        r"(virus detected|call microsoft|computer is infected|win \$|lottery|claim prize|you have won|kbc.*lottery)",
        "Tech-Support / Prize Scam",
    ),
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
    "what", "when", "where", "which", "who", "whom", "whose", "why", "how",
    "very", "really", "actually", "people", "says", "said", "official", "called",
    "known", "located", "popular", "famous", "largest", "biggest", "country",
}

TYPO_MAP = {
    "overflew": "flu",
    "kabadi": "kabaddi",
    "uk": "united kingdom",
    "bd": "bangladesh",
}

TRUSTED_DOMAIN_LABELS = {
    "indianexpress.com": "The Indian Express",
    "thehindu.com": "The Hindu",
    "timesofindia.indiatimes.com": "Times of India",
    "ndtv.com": "NDTV",
    "hindustantimes.com": "Hindustan Times",
    "ncert.nic.in": "NCERT (India)",
    "india.gov.in": "National Portal of India",
    "mea.gov.in": "Ministry of External Affairs (India)",
    "thedailystar.net": "The Daily Star",
    "prothomalo.com": "Prothom Alo",
    "bdnews24.com": "bdnews24.com",
    "dhakatribune.com": "Dhaka Tribune",
    "tbsnews.net": "The Business Standard",
    "unb.com.bd": "UNB",
    "ntvbd.com": "NTV Bangla",
    "jamuna.tv": "Jamuna Television",
    "channel24bd.tv": "Channel 24",
    "en.banglapedia.org": "Banglapedia",
    "bangladesh.gov.bd": "Bangladesh National Portal",
    "bb.org.bd": "Bangladesh Bank",
    "liberationwarmuseumbd.org": "Liberation War Museum",
    "theguardian.com": "The Guardian",
    "bbc.com": "BBC News",
    "bbc.co.uk": "BBC News",
    "reuters.com": "Reuters",
    "apnews.com": "AP News",
    "britannica.com": "Encyclopaedia Britannica",
    "nhs.uk": "NHS (UK)",
    "gov.uk": "GOV.UK",
    "mayoclinic.org": "Mayo Clinic",
}

URL_REGEX = re.compile(
    r"(?:https?://[^\s<>\"']+|www\.[^\s<>\"']+|\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\b(?:/[^\s<>\"']*)?)"
)


def extract_urls_from_text(text: str) -> list[str]:
    candidates = URL_REGEX.findall(text)
    cleaned_urls = []
    for raw in candidates:
        u = raw.rstrip(".,;:!?)")
        if "@" in u and "://" not in u:
            continue
        if len(u) >= 4:
            cleaned_urls.append(u)
    return list(dict.fromkeys(cleaned_urls))


def score_url_with_second_cursor(url: str) -> dict:
    """Runs Second Cursor's ONNX model + explicit hostname rules on a URL."""
    if PHISHING_EXTRACTOR is None or PHISHING_SESSION is None:
        return {"available": False, "error": PHISHING_LOAD_ERROR}

    host = extract_host(url)
    domain = PHISHING_EXTRACTOR.model_input(url)
    vec = np.array([PHISHING_EXTRACTOR.extract(url)], dtype=np.float32)

    input_name = PHISHING_SESSION.get_inputs()[0].name
    outputs = PHISHING_SESSION.run(None, {input_name: vec})

    phish_prob = 0.0
    for out in outputs:
        if isinstance(out, list) and len(out) > 0 and isinstance(out[0], dict):
            prob_map = out[0]
            phish_prob = float(prob_map.get(1, prob_map.get("1", prob_map.get("phishing", 0.0))))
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

    return {
        "available": True,
        "url": url,
        "host": host,
        "domain": domain,
        "phish_prob": phish_prob,
        "impersonation": impersonation,
    }


def normalize_and_extract_keywords(text: str) -> list[str]:
    lower = text.lower()
    for wrong, right in TYPO_MAP.items():
        lower = re.sub(rf"\b{re.escape(wrong)}\b", right, lower)
    words = re.findall(r"[a-zA-Z0-9]{3,}", lower)
    keywords = [w for w in words if w not in STOPWORDS]
    return list(dict.fromkeys(keywords))[:7]


def keyword_overlap_score(keywords: list[str], text: str) -> int:
    text_lower = text.lower()
    score = 0
    for kw in keywords:
        if re.search(rf"\b{re.escape(kw)}s?\b", text_lower):
            score += 1
    return score


def query_google_news_rss(sites_clause: str, query: str, hl: str, gl: str, ceid: str, limit: int = 8) -> list[NewsSource]:
    results: list[NewsSource] = []
    try:
        encoded = urllib.parse.quote(f"{sites_clause} {query}")
        url = f"https://news.google.com/rss/search?q={encoded}&hl={hl}&gl={gl}&ceid={ceid}"
        feed = feedparser.parse(url)
        for entry in feed.entries[:limit]:
            publisher = getattr(getattr(entry, "source", None), "title", "Trusted News")
            clean_title = re.sub(r"\s+-\s+[^-]+$", "", entry.title).strip()
            results.append(NewsSource(title=clean_title, link=entry.link, publisher=publisher))
    except Exception:
        pass
    return results


def query_reference_portals(query: str) -> list[NewsSource]:
    results: list[NewsSource] = []
    ref_sites = (
        "(site:ncert.nic.in OR site:britannica.com OR site:en.banglapedia.org "
        "OR site:india.gov.in OR site:nhs.uk OR site:gov.uk OR site:bangladesh.gov.bd "
        "OR site:bb.org.bd OR site:liberationwarmuseumbd.org)"
    )
    try:
        resp = requests.post(
            "https://html.duckduckgo.com/html/",
            data={"q": f"{ref_sites} {query}"},
            headers={"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"},
            timeout=5,
        )
        if resp.status_code == 200:
            links = re.findall(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', resp.text, re.S)
            for raw_href, raw_title in links[:8]:
                title_clean = re.sub(r"<[^>]+>", "", raw_title).strip()
                uddg_match = re.search(r"uddg=([^&]+)", raw_href)
                actual_url = urllib.parse.unquote(uddg_match.group(1)) if uddg_match else raw_href

                matched_publisher = None
                for domain, label in TRUSTED_DOMAIN_LABELS.items():
                    if domain in actual_url.lower():
                        matched_publisher = label
                        break

                if matched_publisher and title_clean:
                    results.append(NewsSource(title=title_clean, link=actual_url, publisher=matched_publisher))
    except Exception:
        pass
    return results


def verify_sources(claim_text: str) -> tuple[list[NewsSource], list[NewsSource]]:
    keywords = normalize_and_extract_keywords(claim_text)
    if not keywords:
        return [], []

    query = " ".join(keywords)
    min_overlap = 2 if len(keywords) >= 2 else 1

    india_sites = "(site:indianexpress.com OR site:thehindu.com OR site:timesofindia.indiatimes.com OR site:ndtv.com OR site:hindustantimes.com)"
    bd_sites = "(site:thedailystar.net OR site:prothomalo.com OR site:bdnews24.com OR site:dhakatribune.com OR site:tbsnews.net OR site:unb.com.bd OR site:ntvbd.com OR site:jamuna.tv OR site:channel24bd.tv)"
    uk_global_sites = "(site:theguardian.com OR site:bbc.com OR site:bbc.co.uk OR site:reuters.com OR site:apnews.com)"
    fc_sites = "(site:pib.gov.in OR site:altnews.in OR site:boomlive.in OR site:factly.in OR site:rumorscanner.com OR site:dismislab.com OR site:fact-watch.org OR site:boombd.com OR site:fullfact.org OR site:snopes.com)"

    with ThreadPoolExecutor(max_workers=5) as executor:
        fut_in = executor.submit(query_google_news_rss, india_sites, query, "en-IN", "IN", "IN:en", 8)
        fut_bd = executor.submit(query_google_news_rss, bd_sites, query, "en-BD", "BD", "BD:en", 8)
        fut_uk = executor.submit(query_google_news_rss, uk_global_sites, query, "en-GB", "GB", "GB:en", 8)
        fut_ref = executor.submit(query_reference_portals, query)
        fut_fc = executor.submit(query_google_news_rss, fc_sites, query, "en", "US", "US:en", 6)

        raw_candidates = fut_in.result() + fut_bd.result() + fut_uk.result() + fut_ref.result()
        raw_fc = fut_fc.result()

    scored_matches: list[tuple[int, NewsSource]] = []
    seen_titles = set()
    for item in raw_candidates:
        norm_title = item.title.lower()
        if norm_title in seen_titles:
            continue
        score = keyword_overlap_score(keywords, f"{item.title} {item.publisher}")
        if score >= min_overlap:
            seen_titles.add(norm_title)
            scored_matches.append((score, item))

    scored_matches.sort(key=lambda pair: pair[0], reverse=True)
    trusted_matches = [item for _, item in scored_matches[:4]]

    factcheck_debunks = [
        fc for fc in raw_fc if keyword_overlap_score(keywords, fc.title) >= min_overlap
    ][:3]

    return trusted_matches, factcheck_debunks


def has_authentic_camera_exif(pil_img: Image.Image) -> bool:
    """True when the file carries genuine camera/phone capture metadata (Make, Model, Exposure, etc.)."""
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
    """Detect frontal and left/right profile faces with contrast equalization and 25% context padding."""
    rgb = np.array(pil_img)
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
    gray = cv2.equalizeHist(gray)
    h, w = gray.shape

    frontal_cascade = cv2.CascadeClassifier(
        cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
    )
    profile_cascade = cv2.CascadeClassifier(
        cv2.data.haarcascades + "haarcascade_profileface.xml"
    )

    boxes: list[tuple[int, int, int, int]] = []

    frontal = frontal_cascade.detectMultiScale(
        gray, scaleFactor=1.08, minNeighbors=5, minSize=(48, 48)
    )
    if len(frontal) > 0:
        boxes.extend(tuple(map(int, b)) for b in frontal)

    if not boxes:
        left_profiles = profile_cascade.detectMultiScale(
            gray, scaleFactor=1.08, minNeighbors=5, minSize=(48, 48)
        )
        if len(left_profiles) > 0:
            boxes.extend(tuple(map(int, b)) for b in left_profiles)

        flipped_gray = cv2.flip(gray, 1)
        right_profiles = profile_cascade.detectMultiScale(
            flipped_gray, scaleFactor=1.08, minNeighbors=5, minSize=(48, 48)
        )
        if len(right_profiles) > 0:
            for fx, fy, fw, fh in right_profiles:
                boxes.append((int(w - fx - fw), int(fy), int(fw), int(fh)))

    sorted_faces = sorted(boxes, key=lambda rect: rect[2] * rect[3], reverse=True)[:4]
    crops: list[Image.Image] = []

    for fx, fy, fw, fh in sorted_faces:
        pad_x, pad_y = int(fw * 0.25), int(fh * 0.25)
        x1, y1 = max(0, fx - pad_x), max(0, fy - pad_y)
        x2, y2 = min(w, fx + fw + pad_x), min(h, fy + fh + pad_y)
        crops.append(pil_img.crop((x1, y1, x2, y2)))

    return crops


def _extract_fake_score(preds: list[dict]) -> float:
    for item in preds:
        label = item["label"].strip().lower()
        score = float(item["score"])
        if label in ("ai", "fake", "deepfake", "artificial", "ai-generated", "label_0"):
            return score
        if label in ("hum", "human", "real", "realism", "authentic", "label_1"):
            return 1.0 - score
    print(f"[Deepfake Warning] Unexpected model labels: {preds}")
    return float(preds[0]["score"]) if preds else 0.0


def score_image_with_vit(pil_img: Image.Image) -> float:
    """Horizontal-flip Test-Time Augmentation (TTA) on full-context image."""
    flipped = ImageOps.mirror(pil_img)
    batch_preds = DEEPFAKE_PIPELINE([pil_img, flipped])
    scores = [_extract_fake_score(preds) for preds in batch_preds]
    return sum(scores) / len(scores) if scores else 0.0


@app.get("/")
async def home():
    return FileResponse("templates/index.html")


@app.post("/api/check-url", response_model=Verdict)
async def check_url_endpoint(req: UrlCheckRequest):
    res = score_url_with_second_cursor(req.url.strip())
    if not res.get("available"):
        return Verdict(
            risk_level="CAUTION",
            title="ORANGE: Link Scanner Not Ready",
            explanation=f"Install onnxruntime so the Second Cursor link scanner can run ({res.get('error', '')}).",
            advice="Run: pip install onnxruntime",
            sources=[],
        )

    pct = round(res["phish_prob"] * 100)
    if res["phish_prob"] >= 0.65:
        reason = "brand impersonation inside the web address" if res["impersonation"] else "suspicious domain patterns"
        return Verdict(
            risk_level="DANGER",
            title=f"RED ALERT: Dangerous Phishing Link Detected ({pct}% Risk)",
            explanation=f"Second Cursor AI inspected '{res['host']}' and detected {reason}. Scammers use links like this to steal bank passwords or personal details.",
            advice="Do NOT tap or open this link. Delete the message right away.",
            sources=[],
        )
    if res["phish_prob"] >= 0.35:
        return Verdict(
            risk_level="CAUTION",
            title=f"ORANGE: Unfamiliar Link ({pct}% Risk) — Be Careful",
            explanation=f"The website '{res['domain']}' shows some unusual patterns and is not a standard verified portal.",
            advice="Do not enter passwords, OTP codes, or card numbers on this site.",
            sources=[],
        )
    return Verdict(
        risk_level="SAFE",
        title=f"GREEN: Link Structure Looks Safe ({100 - pct}% Clean)",
        explanation=f"Second Cursor AI scanned '{res['domain']}' and found no phishing or brand-impersonation tricks.",
        advice="Still, never share your OTP or bank PIN with anyone.",
        sources=[],
    )


@app.post("/api/chat", response_model=ChatResponse)
async def conversational_chat(req: ChatRequest):
    user_msg = req.message.strip()
    cmd = user_msg.lower()

    if re.search(r"\b(bye|goodbye|stop chatting|end chat|that's all|nothing else)\b", cmd) and len(cmd.split()) <= 6:
        return ChatResponse(
            title="Voice chat ended. I'm right here whenever you need me!",
            reply="Goodbye for now! Take good care of yourself, and press Speak to Beside You anytime you want to talk again.",
            action="end_chat",
        )
    if "male voice" in cmd or "man voice" in cmd:
        return ChatResponse(title="Switched to Male Voice", reply="I switched to the male voice for you. How does this sound?", action="male_voice")
    if "female voice" in cmd or "woman voice" in cmd:
        return ChatResponse(title="Switched to Female Voice", reply="I switched to the female voice for you. How does this sound?", action="female_voice")
    if "light mode" in cmd or "bright mode" in cmd or "brighten" in cmd:
        return ChatResponse(title="Switched to Bright Light Mode", reply="I brightened the screen for you so it is easier on your eyes.", action="light_mode")
    if "dark mode" in cmd:
        return ChatResponse(title="Switched to Dark Mode", reply="I switched the screen to dark mode for you.", action="dark_mode")
    if "glitter" in cmd or "shiny" in cmd:
        return ChatResponse(title="Glitter & Shiny Cursor On", reply="I turned on the shiny glitter cursor so you can easily spot where your mouse is.", action="glitter_cursor")
    if "steady cursor" in cmd or "mouse guide" in cmd or "hand shaking" in cmd:
        return ChatResponse(title="Steady Cursor Guide On", reply="I turned on your steady cursor guide to smooth out any hand tremor.", action="steady_cursor")
    if "open whatsapp" in cmd:
        return ChatResponse(title="Opening WhatsApp Web", reply="I opened WhatsApp Web in a new tab for you.", action="open_whatsapp")
    if "open email" in cmd or "open gmail" in cmd:
        return ChatResponse(title="Opening Email", reply="I opened your email in a new tab for you.", action="open_email")

    if re.search(r"\b(fact check|check a message|verify a message|check this forward|is it true or false)\b", cmd):
        return ChatResponse(
            title="Use 'Speak Message' Below",
            reply="I would love to verify that for you! Please tap the 'Speak Message' button in Section 1 below and read the message out loud.",
            action="guide_factcheck",
        )

    if OLLAMA_AVAILABLE:
        try:
            messages = [
                {
                    "role": "system",
                    "content": (
                        "You are Beside You, a warm, empathetic, intelligent conversational companion for older and disabled computer users. "
                        "Read the conversation history carefully. NEVER repeat a question you already asked. "
                        "Directly acknowledge what the user actually said and keep your answer natural, warm, and concise (2 to 3 spoken sentences)."
                    ),
                }
            ]
            for turn in req.history[-8:]:
                messages.append({"role": turn.role, "content": turn.content})
            messages.append({"role": "user", "content": user_msg})

            res = ollama.chat(model="qwen3:4b", messages=messages, options={"temperature": 0.6})
            reply_text = res.message.content.strip()
            reply_text = re.sub(r"<think>.*?</think>", "", reply_text, flags=re.S).strip()
            if reply_text:
                return ChatResponse(title="Beside You", reply=reply_text, action="none")
        except Exception:
            pass

    if any(w in cmd for w in ["tired", "exhausted", "sleepy", "fatigued"]):
        return ChatResponse(
            title="Take It Easy Today",
            reply="I hear that you are feeling tired. Have you had a chance to rest or drink a glass of water recently? We can take things completely at your pace.",
        )
    if any(w in cmd for w in ["sad", "lonely", "down", "upset", "stressed", "worried", "anxious", "not good", "not great", "bad day"]):
        return ChatResponse(
            title="I Am Right Here With You",
            reply="I am really sorry you are feeling that way, and I am glad you shared it with me. Sometimes talking things through helps—what has been on your mind today?",
        )
    if any(w in cmd for w in ["good", "great", "happy", "wonderful", "fine", "well", "better", "fantastic", "okay"]):
        return ChatResponse(
            title="So Glad to Hear That!",
            reply="I am really glad to hear you are feeling good! Are you planning anything relaxing today, or working on something on your computer?",
        )
    if "time" in cmd:
        now_t = datetime.now().strftime("%I:%M %p")
        return ChatResponse(title=f"It is {now_t}", reply=f"The current time is {now_t}. What else would you like to chat about?")

    return ChatResponse(
        title="I Hear You",
        reply="Thank you for sharing that with me. Tell me more about what you're thinking or doing right now.",
    )


@app.post("/api/check-text", response_model=Verdict)
async def check_text(content: str = Form(...)):
    cleaned = content.strip()
    if not cleaned:
        return Verdict(
            risk_level="CAUTION",
            title="Nothing Entered Yet",
            explanation="Paste or speak a message or suspicious link first so I can check it for scams, phishing links, and facts.",
            advice="Type, paste, or speak a message above and press Check.",
            sources=[],
        )

    # 1. Second Cursor AI Phishing Link Check (runs automatically on any URL in the message)
    urls_found = extract_urls_from_text(cleaned)
    if urls_found and PHISHING_SESSION is not None:
        worst_scan = None
        for u in urls_found:
            scan = score_url_with_second_cursor(u)
            if scan.get("available"):
                if worst_scan is None or scan["phish_prob"] > worst_scan["phish_prob"]:
                    worst_scan = scan

        if worst_scan is not None:
            pct = round(worst_scan["phish_prob"] * 100)
            if worst_scan["phish_prob"] >= 0.65:
                reason = "brand impersonation inside the web address" if worst_scan["impersonation"] else "high-risk phishing domain patterns"
                return Verdict(
                    risk_level="DANGER",
                    title=f"RED ALERT: Dangerous Phishing Link Detected ({pct}% Risk)",
                    explanation=(
                        f"Second Cursor AI scanned the link '{worst_scan['host']}' inside this message and detected {reason}. "
                        "Fake links like this are built to steal bank logins, OTPs, or personal information."
                    ),
                    advice="Do NOT click this link and do not reply. Delete the message immediately.",
                    sources=[],
                )
            if len(cleaned.split()) == 1 and worst_scan["phish_prob"] < 0.35:
                return Verdict(
                    risk_level="SAFE",
                    title=f"GREEN: Website Link Looks Safe ({100 - pct}% Clean)",
                    explanation=f"Second Cursor AI inspected '{worst_scan['domain']}' and found no phishing or brand-impersonation tricks.",
                    advice="Even on safe websites, never share your bank OTP or password with anyone.",
                    sources=[],
                )

    lower = cleaned.lower()
    trusted_matches, factcheck_debunks = verify_sources(cleaned)

    for pattern, label in SCAM_PATTERNS:
        if re.search(pattern, lower):
            return Verdict(
                risk_level="DANGER",
                title=f"RED ALERT: False / Scam Forward ({label})",
                explanation="This message uses urgent scam or forwarding tricks designed to steal information or spread panic.",
                advice="Do not click any links and do not forward this to family groups.",
                sources=factcheck_debunks[:2],
            )

    for pattern, title, explanation, advice in KNOWN_MYTH_PATTERNS:
        if re.search(pattern, lower):
            return Verdict(
                risk_level="DANGER",
                title=f"RED ALERT: {title}",
                explanation=explanation,
                advice=advice,
                sources=(factcheck_debunks + trusted_matches)[:3],
            )

    if factcheck_debunks and any(
        w in factcheck_debunks[0].title.lower()
        for w in ["false", "fake", "hoax", "debunk", "misleading", "fact check", "no,", "not true"]
    ):
        return Verdict(
            risk_level="DANGER",
            title="RED ALERT: Debunked by Fact-Checkers",
            explanation="Independent fact-checking organizations (such as PIB Fact Check, Alt News, Rumor Scanner, Full Fact, BOOM, or Snopes) have investigated this claim and found it to be false or misleading.",
            advice="Tap the fact-check report below to see the truth, and avoid sharing this forward.",
            sources=(factcheck_debunks + trusted_matches)[:3],
        )

    if OLLAMA_AVAILABLE:
        try:
            evidence = "\n".join([f"- {s.title} ({s.publisher})" for s in trusted_matches])
            if not evidence:
                evidence = "No direct matching articles found in trusted news or NCERT/Britannica reference portals."

            res = ollama.chat(
                model="qwen3:4b",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are Beside You, a traffic-light fact-checker for older adults. "
                            "Classify the user's statement into SAFE (Green), CAUTION (Orange), or DANGER (Red). "
                            "Explain clearly in 2 warm sentences."
                        ),
                    },
                    {
                        "role": "user",
                        "content": f"Statement to check:\n{cleaned}\n\nVerified Evidence:\n{evidence}",
                    },
                ],
                format=Verdict.model_json_schema(),
                options={"temperature": 0.1},
            )
            ai_verdict = Verdict.model_validate_json(res.message.content)
            ai_verdict.sources = trusted_matches
            return ai_verdict
        except Exception:
            pass

    keywords = normalize_and_extract_keywords(cleaned)
    strong_hit = any(keyword_overlap_score(keywords, s.title) >= 2 for s in trusted_matches)

    if strong_hit:
        publishers_found = ", ".join(dict.fromkeys(s.publisher for s in trusted_matches[:3]))
        return Verdict(
            risk_level="SAFE",
            title=f"GREEN: Verified — Confirmed by {publishers_found}",
            explanation=(
                f"This matches verified reporting and educational references from {publishers_found}. "
                "Tap any source below if you would like to read the full article."
            ),
            advice="This appears accurate and safe to discuss or share.",
            sources=trusted_matches,
        )

    if trusted_matches:
        return Verdict(
            risk_level="CAUTION",
            title="ORANGE: Partially Related — Read Carefully",
            explanation=(
                "I found related articles mentioning parts of this topic, but not every detail is directly confirmed yet. "
                "WhatsApp forwards sometimes mix real news with exaggeration."
            ),
            advice="Read the trusted articles below carefully before forwarding this to anyone.",
            sources=trusted_matches,
        )

    return Verdict(
        risk_level="CAUTION",
        title="ORANGE: Unverified — Not Yet Confirmed by Trusted Sources",
        explanation=(
            "I checked The Indian Express, The Hindu, Times of India, NCERT, The Daily Star, The Guardian, BBC News, and Banglapedia, and found no confirmation for this claim."
        ),
        advice="Hold off on sharing this until a trusted outlet or official portal confirms it.",
        sources=[],
    )


@app.post("/api/check-media", response_model=Verdict)
async def check_media(file: UploadFile = File(...)):
    contents = await file.read()
    raw_img = Image.open(io.BytesIO(contents))
    real_camera_exif = has_authentic_camera_exif(raw_img)

    img = ImageOps.exif_transpose(raw_img).convert("RGB")
    max_side = max(img.size)
    if max_side > 1600:
        scale = 1600 / max_side
        img = img.resize(
            (int(img.width * scale), int(img.height * scale)),
            Image.Resampling.LANCZOS,
        )

    if DEEPFAKE_PIPELINE is None:
        return Verdict(
            risk_level="CAUTION",
            title="ORANGE: Neural Deepfake Model Not Installed",
            explanation=(
                f"Install 'transformers' and 'torch' so the Vision Transformer deepfake model can run. ({DEEPFAKE_LOAD_ERROR})"
            ),
            advice="Run: pip install transformers torch torchvision",
            sources=[],
        )

    full_fake_prob = score_image_with_vit(img)
    face_crops = extract_face_crops(img)

    if face_crops:
        face_probs = [score_image_with_vit(crop) for crop in face_crops]
        best_face_prob = max(face_probs)
        fake_prob = (0.65 * full_fake_prob) + (0.35 * best_face_prob)
    else:
        best_face_prob = full_fake_prob
        fake_prob = full_fake_prob

    if real_camera_exif:
        fake_prob = max(0.0, fake_prob - 0.12)

    pct = round(fake_prob * 100)
    print(
        f"[Deepfake Check] exif={real_camera_exif}, faces={len(face_crops)}, "
        f"full={full_fake_prob:.3f}, face={best_face_prob:.3f} -> final={pct}%"
    )

    if fake_prob >= 0.70:
        return Verdict(
            risk_level="DANGER",
            title=f"RED ALERT: Deepfake / AI-Generated Image Detected ({pct}% Confidence)",
            explanation=(
                f"Our neural AI image detector analyzed the facial structure, lighting, and pixel patterns "
                f"and flagged this image as {pct}% likely to be AI-generated or digitally manipulated."
            ),
            advice="Do not trust urgent video calls, celebrity endorsements, or money asks connected to this image—call the person directly on their known number.",
            sources=[],
        )

    if fake_prob >= 0.45:
        return Verdict(
            risk_level="CAUTION",
            title=f"ORANGE: Suspicious Manipulation Signals ({pct}% AI Score)",
            explanation=(
                f"The neural detector found moderate signs of heavy digital retouching, filters, or synthetic generation ({pct}% deepfake probability)."
            ),
            advice="Verify who sent this image before believing or sharing any claims attached to it.",
            sources=[],
        )

    real_pct = 100 - pct
    return Verdict(
        risk_level="SAFE",
        title=f"GREEN: Image Appears Authentic ({real_pct}% Real)",
        explanation=(
            f"Our neural detector inspected the facial features, texture, and lighting and found {real_pct}% consistency with an authentic photograph."
        ),
        advice="Even with authentic-looking photos, always verify urgent financial requests independently.",
        sources=[],
    )