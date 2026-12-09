import streamlit as st
import io
import asyncio

st.set_page_config(page_title="Beside You — Safe Internet & AI Protection", page_icon="🛡️", layout="wide")

st.title("🛡️ Beside You — Safe Internet, AI Protection & Voice Companion")
st.caption("Never guess online alone.")

tab1, tab2, tab3 = st.tabs(["🔍 Message & Phishing Link Checker", "🖼️ Deepfake Photo Detector", "💬 Companion Chat"])

with tab1:
    msg = st.text_area("Paste a suspicious SMS, WhatsApp forward, or link:", height=120)
    if st.button("✅ Check If Safe & True", type="primary"):
        if msg.strip():
            with st.spinner("Scanning link signals and cross-checking news & fact-checkers..."):
                from app import check_text, TextCheckRequest
                res = check_text(TextCheckRequest(text=msg))
                level = res.get("level", "orange")
                if level == "red":
                    st.error(f"🚨 {res.get('title', 'Danger')}: {res.get('explanation', '')}")
                elif level == "green":
                    st.success(f"✅ {res.get('title', 'Looks Safe')}: {res.get('explanation', '')}")
                else:
                    st.warning(f"⚠️ {res.get('title', 'Caution')}: {res.get('explanation', '')}")
                if res.get("advice"):
                    st.info(f"**What to do:** {res['advice']}")

with tab2:
    uploaded = st.file_uploader("Upload a photo to scan for AI / Deepfake manipulation", type=["jpg", "jpeg", "png", "webp"])
    if uploaded and st.button("🔍 Scan Photo for Deepfake / AI", type="primary"):
        with st.spinner("Running OpenCV face crop + Vision Transformer..."):
            from fastapi import UploadFile
            from app import check_media
            uf = UploadFile(filename=uploaded.name, file=io.BytesIO(uploaded.getvalue()))
            res = asyncio.run(check_media(uf))
            level = res.get("level", "orange")
            if level == "red":
                st.error(f"🚨 {res.get('title')}: {res.get('explanation')}")
            elif level == "green":
                st.success(f"✅ {res.get('title')}: {res.get('explanation')}")
            else:
                st.warning(f"⚠️ {res.get('title')}: {res.get('explanation')}")

with tab3:
    user_q = st.text_input("Ask Beside You anything:")
    if st.button("Send") and user_q.strip():
        from app import chat, ChatRequest
        reply = chat(ChatRequest(message=user_q, history=[]))
        st.write(f"**Beside You:** {reply.get('reply', '')}")
