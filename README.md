# WebSec Lab — Local Edition

A hands-on web-security learning lab built around the **OWASP Top 10**. It ships the *same* blog application twice — one **deliberately vulnerable** and one **securely hardened** — so you can exploit a flaw in one and see exactly how it's fixed in the other. It also bundles the **AI Security Tutor** chatbot and a live **CVSS exploit dashboard**.

This is the **download-and-run-locally** edition of the lab hosted at **https://webseclab.xyz**. Everything here runs on your own machine — no account, no setup beyond Node.js.

---

## ⚠️ Security warning

The **vulnerable** version is insecure **on purpose** (SQL injection, XSS, IDOR, broken auth, unrestricted upload, etc.).

- Run it **only on your own machine**, bound to `localhost`.
- **Never expose it to the internet** or run it on a shared network.
- The seeded accounts and data are throwaway lab values.

---

## What's inside

```
.
├── vulnerable-version/   # the insecure blog        → http://localhost:3001
├── secure-version/       # the hardened blog        → http://localhost:3002
├── chatbot/              # shared AI Security Tutor (widget + RAG server)
└── cvss-dashboard/       # exploit detection + CVSS scoring (used by the vulnerable app)
```

Both apps share the `chatbot/` and `cvss-dashboard/` folders, so keep this folder structure intact.

---

## How to download

### Option A — Download the ZIP (no git needed)
1. Go to the [repository page](https://github.com/raulg2004/webseclab-local).
2. Click the green **Code** button → **Download ZIP** (or use this [direct ZIP link](https://github.com/raulg2004/webseclab-local/archive/refs/heads/main.zip)).
3. Unzip it anywhere.

### Option B — Clone with git
```bash
git clone https://github.com/raulg2004/webseclab-local.git webseclab-local
cd webseclab-local
```

---

## How to run it

### Prerequisites
- **Node.js 18+** and npm — that's all you need for the two apps.
- *(Optional)* an **OpenRouter API key** or a local **Ollama** model — only if you want the AI tutor to answer (see below).

### 1. Run the **vulnerable** version
```bash
cd vulnerable-version
npm install
npm start
```
Open **http://localhost:3001**

### 2. Run the **secure** version (in a second terminal)
```bash
cd secure-version
npm install
npm start
```
Open **http://localhost:3002**

The SQLite database is created and seeded automatically on first run — no setup needed.

---

## Default credentials

Both versions are seeded with the same demo accounts (the vulnerable version stores them in **plaintext**, the secure version **bcrypt-hashes** them — a good first thing to compare):

| Username | Vulnerable password | Secure password | Role  |
|----------|---------------------|-----------------|-------|
| `admin`  | `admin123`          | `Admin@12345`   | admin |
| `raul`   | `password123`       | `Password@123`  | user  |
| `luca`   | `qwerty`            | `Password@123`  | user  |

There's also a **"Continue as guest"** option for read-only access.

---

## Things to try

Attack the vulnerable app (`:3001`), then try the same attack on the secure app (`:3002`) and watch it get blocked.

| Vulnerability | Try this on the vulnerable app |
|---|---|
| SQL injection | log in with username `admin'--` and any password |
| Stored XSS | post a comment containing `<script>alert('XSS')</script>` |
| IDOR / broken access control | change the post ID in `/posts/edit/1` to edit someone else's post |
| Broken access control | open `/admin` as a normal (non-admin) user |
| Unrestricted upload | upload a `.exe` or `.php` file |

On the vulnerable app, the **CVSS dashboard badge** at the top of the page lights up as exploits are detected and scores each one.

---

## AI Security Tutor (optional)

A chat widget appears in both apps. It explains the vulnerability on the page you're looking at. There are two ways to power it — **without either, the apps still run perfectly**, the chat just returns a friendly "not configured" message.

### Option A — Cloud (easiest)
1. Get a free key at **https://openrouter.ai/keys**.
2. In **both** `vulnerable-version/` and `secure-version/`, create a `.env` from the example and add your key:
   ```bash
   cp .env.example .env
   # then edit .env and set OPENROUTER_API_KEY=sk-or-v1-...
   ```
3. Restart the apps. The tutor now answers via the cloud.

### Option B — Use my fine-tuned model, fully offline (no API key)
This runs **my own fine-tuned security tutor** entirely on your machine. The model file (`.gguf`, ~3 GB) is **not** in the repo because it's too large for git — you download it separately, once.

1. **Install [Ollama](https://ollama.com)** (it runs the model) and the Python deps for retrieval:
   ```bash
   pip install -r chatbot/model/requirements.txt
   ```

2. **Download the fine-tuned model** (~3 GB) and save it as **`webseclab-qwen-q8_0.gguf`** inside the **`chatbot/`** folder (next to `Modelfile`):

   👉 **[Download the model (Google Drive)](https://drive.google.com/file/d/1Zztm7v3arAkBGmCUb4TDJE0rvgduXU6u/view?usp=sharing)**

   Or grab it from the terminal with [`gdown`](https://pypi.org/project/gdown/) (handles Drive's large-file confirmation automatically):
   ```bash
   pip install gdown
   gdown 1Zztm7v3arAkBGmCUb4TDJE0rvgduXU6u -O chatbot/webseclab-qwen-q8_0.gguf
   ```

3. **Register it with Ollama** (one command — `Modelfile` already points at that file):
   ```bash
   cd chatbot
   ollama create webseclab-tutor -f Modelfile
   cd ..
   ```

4. **Start the tutor.** Either just run the apps (`npm start` auto-launches the RAG server `chatbot/model/serve.py` on port **5001**), or start it standalone:
   ```bash
   ./chatbot/model/run-ai.sh
   ```
   As long as Ollama is serving `webseclab-tutor`, the tutor works fully offline.

> Priority order: the apps try your **local model** first, then fall back to **OpenRouter** if it's not running. So you can set up either option — or both.

---

## Troubleshooting

- **Port already in use** — something else is on `3001`/`3002`. Stop it, or change the `PORT` in the app's `server.js`.
- **Chat says it's not configured** — that's expected until you set up the AI tutor (above). The rest of the lab works regardless.
- **`npm install` errors** — make sure you're on Node.js 18+ (`node -v`).