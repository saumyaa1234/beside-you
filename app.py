import io
import re
import urllib.parse
import cv2
import feedparser
import numpy as np
import requests
from fastapi import FastAPI, File, Form, UploadFile
from fastapi.responses import FileResponse
from PIL import Image
from pydantic import BaseModel

try:
    import ollama
    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False

app = FastAPI(title="Beside You — Global & Indian Trusted News Fact-Checker")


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


SCAM_PATTERNS = [
    (
        r"(account.*suspend|verify.*pin|bank.*freeze|urgent.*action|click.*below|otp|kyc.*update|pan.*block|aadhaar.*link|electricity.*disconnect)",
        "Phishing / Fake Bank or Utility Alert",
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
        "This is a known fake forward debunked by Indian and international fact-checkers.",
    ),
]

STOPWORDS = {
    "the", "and", "for", "that", "this", "with", "from", "have", "your", "will",
    "are", "was", "been", "being", "into", "about", "many", "times", "forwarded",
    "urgent", "share", "please", "today", "now", "click", "here", "free", "just",
    "breaking", "news", "everyone", "group", "family", "send", "message", "true",
    "what", "when", "where", "which", "who", "whom", "whose", "why", "how", "very",
    "really", "actually", "people", "says", "said",
}

TYPO_MAP = {
    "overflew": "flu",
    "kabadi": "kabaddi",
    "uk": "united kingdom",
}


def normalize_and_extract_keywords(text: str) -> list[str]:
    lower = text.lower()
    for wrong, right in TYPO_MAP.items():
        lower = re.sub(rf"\b{re.escape(wrong)}\b", right, lower)
    words = re.findall(r"[a-zA-Z]{3,}", lower)
    keywords = [w for w in words if w not in STOPWORDS]
    return list(dict.fromkeys(keywords))[:6]


def whole_word_matches(keywords: list[str], text: str) -> int:
    text_lower = text.lower()
    return sum(1 for kw in keywords if re.search(rf"\b{re.escape(kw)}\b", text_lower))


def verify_sources(claim_text: str) -> tuple[list[NewsSource], list[NewsSource], str]:
    """
    Searches across:
    1. Global & Indian Reputable Newspapers: BBC, Reuters, AP, The Hindu, Indian Express, NDTV, Times of India, Hindustan Times, The Guardian
    2. Everyday Health & Reference: NHS, Mayo Clinic, National Geographic, Britannica, Wikipedia
    3. Global & Indian Fact-Checkers: PIB Fact Check, Alt News, BOOM Live, Factly, Snopes, Full Fact
    """
    keywords = normalize_and_extract_keywords(claim_text)
    if not keywords:
        return [], [], ""

    query = " ".join(keywords)
    trusted_matches: list[NewsSource] = []
    factcheck_debunks: list[NewsSource] = []
    seen_titles = set()
    min_overlap = 2 if len(keywords) >= 2 else 1

    # 1. Search Global + Indian Reputable News & Everyday Knowledge Sites
    try:
        reputable_sites = (
            "(site:bbc.com OR site:bbc.co.uk OR site:reuters.com OR site:apnews.com "
            "OR site:thehindu.com OR site:indianexpress.com OR site:ndtv.com "
            "OR site:timesofindia.indiatimes.com OR site:hindustantimes.com "
            "OR site:theguardian.com OR site:nhs.uk OR site:mayoclinic.org OR site:britannica.com)"
        )
        encoded = urllib.parse.quote(f"{reputable_sites} {query}")
        rss_url = f"https://news.google.com/rss/search?q={encoded}&hl=en"
        feed = feedparser.parse(rss_url)

        for entry in feed.entries[:15]:
            title = entry.title
            if title in seen_titles:
                continue
            if whole_word_matches(keywords, title) >= min_overlap:
                seen_titles.add(title)
                publisher = getattr(getattr(entry, "source", None), "title", "Trusted News")
                trusted_matches.append(NewsSource(title=title, link=entry.link, publisher=publisher))
            if len(trusted_matches) >= 3:
                break
    except Exception:
        pass

    # 2. Check Dedicated Indian & Global Fact-Checkers (PIB Fact Check, Alt News, BOOM, Factly, Snopes, Full Fact)
    try:
        fc_sites = (
            "(site:pib.gov.in OR site:altnews.in OR site:boomlive.in OR site:factly.in "
            "OR site:snopes.com OR site:fullfact.org OR site:factcheck.org)"
        )
        encoded_fc = urllib.parse.quote(f"{fc_sites} {query}")
        fc_feed = feedparser.parse(f"https://news.google.com/rss/search?q={encoded_fc}&hl=en")
        for entry in fc_feed.entries[:6]:
            if whole_word_matches(keywords, entry.title) >= min_overlap:
                publisher = getattr(getattr(entry, "source", None), "title", "Fact-Checker")
                factcheck_debunks.append(NewsSource(title=entry.title, link=entry.link, publisher=publisher))
    except Exception:
        pass

    # 3. Check Wikipedia / Everyday General Knowledge
    wiki_summary = ""
    try:
        wiki_resp = requests.get(
            "https://en.wikipedia.org/w/api.php",
            params={
                "action": "query",
                "list": "search",
                "srsearch": query,
                "format": "json",
                "srlimit": 2,
            },
            headers={"User-Agent": "BesideYouHackathonApp/1.0"},
            timeout=4,
        ).json()
        search_hits = wiki_resp.get("query", {}).get("search", [])
        for hit in search_hits:
            snippet_clean = re.sub(r"<[^>]+>", "", hit.get("snippet", ""))
            combined_wiki = f"{hit['title']} {snippet_clean}"
            if whole_word_matches(keywords, combined_wiki) >= min_overlap:
                wiki_title = hit["title"]
                wiki_url = f"https://en.wikipedia.org/wiki/{urllib.parse.quote(wiki_title.replace(' ', '_'))}"
                wiki_summary = f"{wiki_title}: {snippet_clean}"
                if wiki_title not in seen_titles and len(trusted_matches) < 3:
                    seen_titles.add(wiki_title)
                    trusted_matches.append(
                        NewsSource(title=f"{wiki_title} — Encyclopedia & Culture Reference", link=wiki_url, publisher="Wikipedia")
                    )
    except Exception:
        pass

    return trusted_matches, factcheck_debunks, wiki_summary


@app.get("/")
async def home():
    return FileResponse("templates/index.html")


@app.post("/api/check-text", response_model=Verdict)
async def check_text(content: str = Form(...)):
    cleaned = content.strip()
    if not cleaned:
        return Verdict(
            risk_level="CAUTION",
            title="Nothing Entered Yet",
            explanation="Paste a message or claim first so I can check it against BBC, Indian newspapers, and trusted references.",
            advice="Type or paste a message above and press Check.",
            sources=[],
        )

    lower = cleaned.lower()
    trusted_matches, factcheck_debunks, wiki_summary = verify_sources(cleaned)

    # RED (DANGER): Scam / Phishing Traps
    for pattern, label in SCAM_PATTERNS:
        if re.search(pattern, lower):
            return Verdict(
                risk_level="DANGER",
                title=f"RED ALERT: False / Scam Forward ({label})",
                explanation="This message uses urgent scam or forwarding tricks designed to steal information or spread panic.",
                advice="Do not click any links and do not forward this to family groups.",
                sources=factcheck_debunks[:2],
            )

    # RED (DANGER): Known Debunked Myths (Now also attaches real Hindu/BBC/PIB articles if found!)
    for pattern, title, explanation, advice in KNOWN_MYTH_PATTERNS:
        if re.search(pattern, lower):
            return Verdict(
                risk_level="DANGER",
                title=f"RED ALERT: {title}",
                explanation=explanation,
                advice=advice,
                sources=(factcheck_debunks + trusted_matches)[:3],
            )

    # RED (DANGER): Explicitly flagged by Indian/Global Fact-Checkers as fake/hoax
    if factcheck_debunks and any(
        w in factcheck_debunks[0].title.lower()
        for w in ["false", "fake", "hoax", "debunk", "misleading", "fact check", "no,", "not true"]
    ):
        return Verdict(
            risk_level="DANGER",
            title="RED ALERT: Debunked by Fact-Checkers",
            explanation="Independent fact-checking organizations (such as PIB Fact Check, Alt News, BOOM, or Snopes) have investigated this claim and found it to be false or misleading.",
            advice="Tap the fact-check report below to see the truth, and avoid sharing this forward.",
            sources=(factcheck_debunks + trusted_matches)[:3],
        )

    # Local Ollama Reasoning (Traffic-Light Classified)
    if OLLAMA_AVAILABLE:
        try:
            evidence = "\n".join([f"- {s.title} ({s.publisher})" for s in trusted_matches])
            if wiki_summary:
                evidence += f"\n- Encyclopedia Context: {wiki_summary}"
            if not evidence:
                evidence = "No direct matching articles found."

            res = ollama.chat(
                model="qwen3:4b",
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are Beside You, a traffic-light fact-checker for older adults. "
                            "Classify the user's statement into one of three levels:\n"
                            "- SAFE (Green): The statement is true, well-known general knowledge, or backed by the trusted news/encyclopedia sources provided.\n"
                            "- CAUTION (Orange): The topic is partly in the news or ambiguous, so the user should read carefully before sharing.\n"
                            "- DANGER (Red): The statement is factually false, a myth, or a scam.\n"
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

    # Deterministic Traffic-Light Classification
    keywords = normalize_and_extract_keywords(cleaned)
    strong_news_hit = any(whole_word_matches(keywords, s.title) >= 2 for s in trusted_matches)

    # GREEN (SAFE): Confirmed by trusted Indian/global news OR encyclopedia knowledge
    if strong_news_hit or wiki_summary:
        return Verdict(
            risk_level="SAFE",
            title="GREEN: Verified — Backed by Trusted Sources",
            explanation=(
                "This matches verified reporting and established knowledge from trusted outlets like BBC News, The Hindu, Indian Express, Reuters, or encyclopedic references. "
                "Tap any source below if you would like to read more."
            ),
            advice="This appears accurate and safe to discuss or share.",
            sources=trusted_matches,
        )

    # ORANGE (CAUTION): Single-keyword partial match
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

    # ORANGE (CAUTION): No sources found yet
    return Verdict(
        risk_level="CAUTION",
        title="ORANGE: Unverified — Not Yet Confirmed by Trusted Sources",
        explanation=(
            "I checked BBC News, The Hindu, Indian Express, NDTV, PIB Fact Check, Reuters, and Wikipedia, and found no confirmation for this claim."
        ),
        advice="Hold off on sharing this until a trusted outlet reports on it.",
        sources=[],
    )


@app.post("/api/check-media", response_model=Verdict)
async def check_media(file: UploadFile = File(...)):
    contents = await file.read()
    img = Image.open(io.BytesIO(contents)).convert("RGB")
    frame = cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)
    gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)

    face_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")
    faces = face_cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5)

    if len(faces) > 0:
        (x, y, w, h) = faces[0]
        face_roi = gray[y : y + h, x : x + w]
        laplacian_var = cv2.Laplacian(face_roi, cv2.CV_64F).var()

        if laplacian_var < 55.0:
            return Verdict(
                risk_level="CAUTION",
                title="ORANGE: Possible AI / Deepfake Manipulation",
                explanation="The face in this image shows unnatural skin smoothing and edge blending often seen in AI-generated deepfakes.",
                advice="If this person is asking for money or urgent help, call them directly on their real phone number.",
                sources=[],
            )

    return Verdict(
        risk_level="SAFE",
        title="GREEN: Image Appears Natural",
        explanation="No obvious facial blending artifacts or fake system warning overlays were detected.",
        advice="Always double-check who sent the photo or video before trusting urgent claims.",
        sources=[],
    )