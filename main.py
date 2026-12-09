import threading
import webbrowser
import customtkinter as ctk
import pyperclip
import pyttsx3
import speech_recognition as sr
from cursor_guard import CursorGuard
from scam_detector import check_screen_deepfake_and_scams, check_text_safety

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class KindredApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Kindred AI — Your Digital Companion")
        self.geometry("540x680")
        self.attributes("-topmost", True)  # Stays gently beside their browser/email

        self.cursor_guard = CursorGuard(smoothing=0.35)
        self.tts = pyttsx3.init()
        self.tts.setProperty("rate", 155)

        # Title Header
        self.header = ctk.CTkLabel(
            self, text="Kindred AI Companion", font=("Arial", 28, "bold")
        )
        self.header.pack(pady=(20, 5))

        self.subtitle = ctk.CTkLabel(
            self, text="I steady your mouse, check messages, and keep you safe.",
            font=("Arial", 15), text_color="#A0AEC0"
        )
        self.subtitle.pack(pady=(0, 20))

        # Status / Verdict Card
        self.status_frame = ctk.CTkFrame(self, corner_radius=16, fg_color="#1E293B")
        self.status_frame.pack(fill="x", padx=24, pady=10)

        self.verdict_title = ctk.CTkLabel(
            self.status_frame, text="Ready to Help", font=("Arial", 20, "bold"), text_color="#38BDF8"
        )
        self.verdict_title.pack(pady=(15, 5), padx=15)

        self.verdict_body = ctk.CTkLabel(
            self.status_frame,
            text="Copy any email or WhatsApp message and click below, or press Speak to talk to me.",
            font=("Arial", 15), wraplength=450, justify="center"
        )
        self.verdict_body.pack(pady=(0, 15), padx=15)

        # Giant Accessible Buttons
        self.btn_voice = ctk.CTkButton(
            self, text="🎤  Speak to Kindred", font=("Arial", 20, "bold"),
            height=65, corner_radius=14, fg_color="#2563EB", command=self.start_voice_thread
        )
        self.btn_voice.pack(fill="x", padx=24, pady=8)

        self.btn_check_msg = ctk.CTkButton(
            self, text="🛡️  Check Copied Email / WhatsApp", font=("Arial", 19, "bold"),
            height=65, corner_radius=14, fg_color="#059669", command=self.verify_clipboard
        )
        self.btn_check_msg.pack(fill="x", padx=24, pady=8)

        self.btn_check_screen = ctk.CTkButton(
            self, text="👁️  Check Screen for Deepfakes", font=("Arial", 19, "bold"),
            height=65, corner_radius=14, fg_color="#7C3AED", command=self.verify_screen
        )
        self.btn_check_screen.pack(fill="x", padx=24, pady=8)

        # Tremor Cursor Toggle
        self.cursor_switch = ctk.CTkSwitch(
            self, text="Steady Cursor Mode (Reduces Hand Shake)", font=("Arial", 16, "bold"),
            command=self.toggle_cursor_guard
        )
        self.cursor_switch.pack(pady=18)

        # Unlock button (appears when scam lock blocks clicks)
        self.btn_unlock = ctk.CTkButton(
            self, text="Unlock Screen Clicks", font=("Arial", 15),
            fg_color="#475569", command=self.unlock_clicks
        )

    def speak(self, text: str):
        def _run():
            self.tts.say(text)
            self.tts.runAndWait()
        threading.Thread(target=_run, daemon=True).start()

    def display_verdict(self, result):
        colors = {"SAFE": "#34D399", "CAUTION": "#FBBF24", "DANGER": "#F87171"}
        self.verdict_title.configure(text=result.title, text_color=colors.get(result.risk_level, "#38BDF8"))
        self.verdict_body.configure(text=f"{result.explanation}\n\n{result.advice}")

        # Activate Scam Click-Lock if DANGER is detected
        if result.risk_level == "DANGER":
            self.cursor_guard.block_clicks = True
            self.btn_unlock.pack(pady=5)
        else:
            self.cursor_guard.block_clicks = False
            self.btn_unlock.pack_forget()

        self.speak(f"{result.title}. {result.explanation} {result.advice}")

    def unlock_clicks(self):
        self.cursor_guard.block_clicks = False
        self.btn_unlock.pack_forget()
        self.verdict_title.configure(text="Clicks Unlocked", text_color="#38BDF8")

    def toggle_cursor_guard(self):
        if self.cursor_switch.get() == 1:
            self.cursor_guard.start()
            self.speak("Steady cursor mode is now on.")
        else:
            self.cursor_guard.stop()
            self.speak("Steady cursor mode turned off.")

    def verify_clipboard(self):
        copied_text = pyperclip.paste()
        result = check_text_safety(copied_text)
        self.display_verdict(result)

    def verify_screen(self):
        result = check_screen_deepfake_and_scams()
        self.display_verdict(result)

    def start_voice_thread(self):
        self.verdict_title.configure(text="Listening...", text_color="#FBBF24")
        threading.Thread(target=self._listen_and_act, daemon=True).start()

    def _listen_and_act(self):
        recognizer = sr.Recognizer()
        with sr.Microphone() as source:
            try:
                audio = recognizer.listen(source, timeout=5, phrase_time_limit=8)
                cmd = recognizer.recognize_google(audio).lower()
                self.verdict_body.configure(text=f"You said: \"{cmd}\"")

                if any(w in cmd for w in ["message", "email", "whatsapp", "forward", "scam"]):
                    self.after(0, self.verify_clipboard)
                elif any(w in cmd for w in ["screen", "video", "deepfake", "real"]):
                    self.after(0, self.verify_screen)
                elif "steady" in cmd or "mouse" in cmd or "cursor" in cmd:
                    self.cursor_switch.select()
                    self.after(0, self.toggle_cursor_guard)
                elif "open email" in cmd or "gmail" in cmd:
                    self.speak("Opening your email now.")
                    webbrowser.open("https://mail.google.com")
                elif "open whatsapp" in cmd:
                    self.speak("Opening WhatsApp Web now.")
                    webbrowser.open("https://web.whatsapp.com")
                else:
                    self.speak("You can ask me to check a message, check your screen for deepfakes, or turn on steady cursor mode.")
            except Exception:
                self.verdict_title.configure(text="Didn't Catch That", text_color="#F87171")
                self.speak("Sorry, I didn't hear you clearly. Press Speak to try again.")

if __name__ == "__main__":
    app = KindredApp()
    app.mainloop()