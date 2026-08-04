# Oga_ZeroTrust — Real-Time Scam & Phishing Protection

Part of the OgaShield Technologies pipeline. A browser extension that:

1. **Checks every site you visit in real time** against known phishing patterns and threat databases
2. **Analyzes suspicious messages** (paste any WhatsApp/email/DM text) for social engineering tactics, using the same AI reasoning approach as OGA_WATCHAFRI
3. **Alerts immediately** via a badge on the toolbar icon, a browser notification, and an in-page warning banner on dangerous sites

## How URL checking works (3 layers, cheapest/fastest first)

1. **Heuristics** (instant, free, no signup) — catches typosquatting patterns like `gtb-verify-secure.com`, raw IP addresses, punycode look-alikes, suspicious TLDs
2. **URLhaus** (free, no signup) — checks against abuse.ch's public malware/phishing URL database
3. **Google Safe Browsing** (optional, needs a free API key) — best coverage, only runs if you add `GOOGLE_SAFE_BROWSING_KEY`

This means the extension works fully from day one, with Google Safe Browsing as an easy upgrade later.

---

## Part 1: Deploy the backend

1. Push the `backend/` folder to a new GitHub repo (e.g. `oga-zerotrust-backend`)
2. On Render: **New → Web Service** → connect the repo
   - Build command: `pip install -r requirements.txt`
   - Start command: `gunicorn app:app`
3. Add a **PostgreSQL** instance on Render (same as your other OgaShield services) — this auto-sets `DATABASE_URL`
4. In the service's **Environment** tab, add:
   - `JWT_SECRET` — any long random string (generate with `python3 -c "import secrets; print(secrets.token_hex(32))"`)
   - `GROQ_API_KEY` — reuse the same key from OGA_WATCHAFRI, or create a new one free at [console.groq.com](https://console.groq.com/keys)
   - `GOOGLE_SAFE_BROWSING_KEY` — optional, skip for now
5. Deploy. Visit `https://your-service.onrender.com/health` — should show `"status": "Oga_ZeroTrust backend is live"`

## Part 2: Load the browser extension

1. Open `extension/background.js` and `extension/popup.js` — update `DEFAULT_API_BASE` at the top of each to your actual Render URL from Part 1
2. Open Chrome → `chrome://extensions`
3. Turn on **Developer mode** (top right toggle)
4. Click **Load unpacked** → select the `extension/` folder
5. The Oga_ZeroTrust shield icon should appear in your toolbar

## Part 3: Test it

1. Click the extension icon → **Sign up** with an email/password
2. Visit any normal site (e.g. google.com) — badge should stay clear, popup should show "This site looks safe"
3. Test a scam-pattern URL by typing one directly in the address bar, e.g. `http://gtb-verify-secure-login.tk` (it won't actually load since it's not real, but the extension checks the URL on navigation attempt)
4. In the popup, paste a suspicious message like *"Your account will be suspended, click here to verify your BVN immediately"* into the message box and click **Analyze**

---

## What's NOT built yet (by design — see the phased roadmap)

- Real-time OS-level device scanning (antivirus-style) — this needs a native background agent, a much bigger build than a browser extension. Deliberately deferred to a later phase once there's revenue/team to support it.
- Nothing here reads your private messages automatically — message analysis is always something you paste in yourself, never automatic surveillance. This matches the same transparent-privacy stance as OGA_WATCHAFRI.

## Notes on the icons

The icons in `extension/icons/` are simple placeholders (navy/gold shield shape) generated to get the extension loading correctly. Swap them for your real OgaShield brand assets whenever convenient — Chrome requires the icon files to exist, but their design doesn't affect functionality.
