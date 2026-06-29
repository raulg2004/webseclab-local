#RAG inference server for the security assistant
#retrieval (sentence-transformers over dataset.json) + generation local Ollama

import json
import os
import re
import sys
import urllib.request

import numpy as np
from flask import Flask, request, jsonify
from flask_cors import CORS
from sentence_transformers import SentenceTransformer

#config
DATASET_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dataset.json")
PORT = int(os.environ.get("PORT", "5001"))

#local generator served by Ollama
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/chat")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "webseclab-tutor")
GEN_TOKENS = int(os.environ.get("GEN_TOKENS", "400"))
GEN_TEMP = float(os.environ.get("GEN_TEMP", "0.3"))

#shared secret when set (i.e. when serve.py is exposed publicly via a tunnel), /chat requires the matching X-Chatbot-Secret header. Empty = open (localhost dev)
CHATBOT_SECRET = os.environ.get("CHATBOT_SECRET", "")

#RAG similarity threshold (cosine, 0-1) here below this is the question off-topic
RAG_THRESHOLD = float(os.environ.get("RAG_THRESHOLD", "0.40"))
TOP_K = int(os.environ.get("TOP_K", "3"))

OFF_TOPIC_REPLY = (
    "I am a security education assistant for this web application. "
    "I can explain vulnerabilities like SQL injection, XSS, CSRF, IDOR, "
    "and insecure file upload — ask me about anything you see on this page."
)

#flask
app = Flask(__name__)
CORS(app)

#load RAG knowledge base
print("Loading RAG embedding model (all-MiniLM-L6-v2)...")
_embedder = SentenceTransformer("all-MiniLM-L6-v2")

if not os.path.exists(DATASET_PATH):
    print(f"WARNING: {DATASET_PATH} not found — RAG disabled.")
    _kb_answers, _kb_pages, _kb_stance, _kb_embeddings = [], [], [], None
else:
    with open(DATASET_PATH, encoding="utf-8") as _f:
        _dataset = json.load(_f)
    _kb_answers = [e["output"] for e in _dataset]
    #drop the "...about the X:" preamble so similarity uses just the question text
    _kb_questions = [
        e["input"].split(": ", 1)[1] if ": " in e["input"] else e["input"]
        for e in _dataset
    ]
    _PAGE_RE = re.compile(r"about the (.+?):")
    _kb_pages = [
        (_PAGE_RE.search(e["input"]).group(1) if _PAGE_RE.search(e["input"]) else "")
        for e in _dataset
    ]
    #stance lets the secure tutor avoid surfacing pure-attack notes as context
    _ATTACK_KW = ("step 1:", "' or", "union select", "admin'--", "<script>",
                   "onerror", "document.cookie", "payload", "burp", "sqlmap",
                   "hydra", "rockyou")
    _DEFENSE_KW = ("secure version", "dompurify", "helmet", "parameterized",
                   "bcrypt", "csurf", "403", "rate limit", "rate-limit",
                   "prevent", "blocked", "samesite", "sanitiz", "escap")

    def _stance(ans: str) -> str:
        a = ans.lower()
        atk = any(k in a for k in _ATTACK_KW)
        dfn = any(k in a for k in _DEFENSE_KW)
        if atk and dfn: return "both"
        if atk: return "attack"
        if dfn: return "defense"
        return "neutral"

    _kb_stance = [_stance(a) for a in _kb_answers]
    print(f"  Embedding {len(_kb_questions)} knowledge base entries...")
    _kb_embeddings = _embedder.encode(
        _kb_questions, normalize_embeddings=True, batch_size=64, show_progress_bar=False,
    )
    print(f"  RAG ready — {_kb_embeddings.shape[0]} entries, {_kb_embeddings.shape[1]}-dim.")


def _ollama_up() -> bool:
    try:
        urllib.request.urlopen("http://localhost:11434/api/tags", timeout=2)
        return True
    except Exception:
        return False


print(
    f"Server ready — generator=ollama:{OLLAMA_MODEL} ({'up' if _ollama_up() else 'NOT running — start `ollama serve`'}), "
    f"RAG={'on (' + str(len(_kb_answers)) + ' entries)' if _kb_embeddings is not None else 'off'}. "
    f"Listening on 0.0.0.0:{PORT}"
)


#detects a "how do I do X" walkthrough request vs a "what is X" concept question
_WALKTHROUGH_RE = re.compile(
    r"\b(how (to|do i|can i|would i)|give me|step|steps|walk me|show me|perform|"
    r"demonstrate|exploit it|do it)\b", re.IGNORECASE,
)

#true when the question is about the current page ("this page", "here"), we then restrict retrieval to that page so answers don't wander to other pages
_PAGE_SCOPED_RE = re.compile(
    r"\b(this page|on this|in this|this form|here|this login|this dashboard|"
    r"this search|this upload|this profile|this post)\b", re.IGNORECASE,
)


#RAG retrieval
def _retrieve(message: str, page: str, mode: str = "vulnerable", k: int = TOP_K):
    """Return top-k (answer, score), mode-filtered, page- and intent-boosted."""
    if _kb_embeddings is None:
        return []
    q_emb = _embedder.encode([message], normalize_embeddings=True)
    scores = np.dot(_kb_embeddings, q_emb.T).squeeze().copy()

    #on the secure app, never feed a pure-attack note as context; prefer defenses
    if mode == "secure":
        for i, st in enumerate(_kb_stance):
            if st == "attack":
                scores[i] = -1.0
            elif st in ("defense", "both"):
                scores[i] += 0.08

    #if the question is about "this page", restrict to that page, otherwise just boost the current page so it still steers more general questions
    if page:
        page_scoped = bool(_PAGE_SCOPED_RE.search(message))
        for i, p in enumerate(_kb_pages):
            if p == page:
                scores[i] += 0.12
            elif page_scoped:
                scores[i] = -1.0 #off-page notes excluded for "this page" queries

    #how do I do X → prefer hands-on walkthrough notes (vulnerable app only)
    if mode != "secure" and _WALKTHROUGH_RE.search(message):
        for i, st in enumerate(_kb_stance):
            if st in ("attack", "both"):
                scores[i] += 0.07

    #collect the top-k distinct answers - the dataset has ~5 reworded questions per answer, so de-duping avoids feeding the model the same note repeated
    order, out, seen = np.argsort(scores)[::-1], [], set()
    for i in order:
        if scores[int(i)] < 0: #masked (wrong mode or off-page) - never return
            break
        ans = _kb_answers[int(i)]
        if ans in seen:
            continue
        seen.add(ans)
        out.append((ans, float(scores[int(i)])))
        if len(out) >= k:
            break
    return out


def _truncate(text: str, max_chars: int = 700) -> str:
    if len(text) <= max_chars:
        return text
    cut = text[:max_chars].rfind('.')
    return text[:cut + 1] if cut > max_chars // 2 else text[:max_chars]


#generation via local Ollama
def _ollama_generate(message: str, page: str, mode: str, context: str) -> str:
    if mode == "secure":
        role = (
            f"You are a web-security tutor for the SECURE version of a deliberately built "
            f"lab web application. The student is on the '{page}' page. Explain how this app's "
            f"protections block attacks and why, using ONLY the reference notes below. Do NOT "
            f"give working exploit steps. Be concise and specific to this app. Always answer in English."
        )
    else:
        role = (
            f"You are a hands-on web-security tutor for the deliberately VULNERABLE version of a "
            f"lab web application (a blog). The student is on the '{page}' page. Answer specifically "
            f"for THIS application using ONLY the reference notes below — show the exact payloads, "
            f"URLs and commands from the notes. Use only the file paths, table names and column names "
            f"that actually appear in the notes; never invent endpoints like 'login.php' or tables not "
            f"mentioned (this app is Node/Express with an SQLite 'users' table). Be concise and practical. "
            f"If the notes do not cover the question, say you can only help with this app's security topics. "
            f"Always answer in English."
        )
    user = f"Reference notes for the {page} page:\n{context}\n\nStudent question: {message}"
    payload = {
        "model": OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": role},
            {"role": "user", "content": user},
        ],
        "stream": False,
        "options": {"temperature": GEN_TEMP, "num_predict": GEN_TOKENS},
    }
    req = urllib.request.Request(
        OLLAMA_URL, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        out = json.loads(resp.read())
    return out["message"]["content"].strip()


def generate_response(message: str, page: str, mode: str) -> str:
    hits = _retrieve(message, page, mode, k=TOP_K)

    #off-topic - nothing in the knowledge base is close enough
    if not hits or hits[0][1] < RAG_THRESHOLD:
        return OFF_TOPIC_REPLY

    context = "\n\n".join(
        f"[{i + 1}] {_truncate(ans, 700)}" for i, (ans, _score) in enumerate(hits)
    )
    try:
        return _ollama_generate(message, page, mode, context)
    except Exception:
        #ollama unreachable - degrade gracefully to the best retrieved note verbatim
        return hits[0][0]


#routes
@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "generator": f"ollama:{OLLAMA_MODEL}",
        "ollama_up": _ollama_up(),
        "rag": _kb_embeddings is not None,
        "kb_size": len(_kb_answers),
    })


@app.route("/chat", methods=["POST"])
def chat():
    if CHATBOT_SECRET and request.headers.get("X-Chatbot-Secret") != CHATBOT_SECRET:
        return jsonify({"error": "unauthorized"}), 403
    data = request.get_json(force=True, silent=True) or {}
    message = data.get("message", "").strip()
    page = data.get("page", "Dashboard").strip()
    mode = data.get("mode", "vulnerable").strip()

    if not message:
        return jsonify({"error": "message is required"}), 400

    try:
        return jsonify({"response": generate_response(message, page, mode)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, debug=False)
