//factory function returns a plain (req, res) handler, keeping this module free of express coupling
//mount with: app.post('/api/chat', require('../../chatbot/routes/chat')('vulnerable'))
//self-hosted model via serve.py (RAG + fine-tuned Qwen on Ollama), 2) OpenRouter fallback

const { buildVulnerableSystemPrompt } = require('../config/vulnerable-context');
const { buildSecureSystemPrompt } = require('../config/secure-context');

//serve.py url - over the cloudflare tunnel in production, localhost in dev
const LOCAL_MODEL_URL = process.env.LOCAL_MODEL_URL || 'http://localhost:5001/chat';
//inference can take a few seconds, so use a generous timeout
const LOCAL_TIMEOUT_MS = parseInt(process.env.LOCAL_TIMEOUT_MS || '30000', 10);
//shared secret for serve.py when it is exposed over a tunnel; empty in local dev
const LOCAL_MODEL_SECRET = process.env.LOCAL_MODEL_SECRET || '';

//aborts the fetch after LOCAL_TIMEOUT_MS so a stalled local server doesn't block the response
async function tryLocalModel(message, page, mode) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), LOCAL_TIMEOUT_MS);

    try {
        const headers = { 'Content-Type': 'application/json' };
        if (LOCAL_MODEL_SECRET) headers['X-Chatbot-Secret'] = LOCAL_MODEL_SECRET;
        const res = await fetch(LOCAL_MODEL_URL, {
            method: 'POST',
            headers,
            body: JSON.stringify({ message, page, mode }),
            signal: controller.signal,
        });
        clearTimeout(timer);
        if (!res.ok) return null;
        const data = await res.json();
        //nullish coalescing: an empty string still counts as a reply, only null/undefined falls back
        return data.response ?? null;
    } catch {
        clearTimeout(timer);
        return null;
    }
}

//builds a mode-specific system prompt so the cloud model answers in the right security context
async function tryOpenRouter(message, page, mode, apiKey) {
    const systemPrompt = mode === 'vulnerable'
        ? buildVulnerableSystemPrompt(page || 'Unknown Page')
        : buildSecureSystemPrompt(page || 'Unknown Page');

    const res = await fetch('https://openrouter.ai/api/v1/chat/completions', {
        method: 'POST',
        headers: {
            'Authorization': `Bearer ${apiKey}`,
            'Content-Type': 'application/json',
            'HTTP-Referer': mode === 'vulnerable' ? 'http://localhost:3001' : 'http://localhost:3002',
            'X-Title': 'Security Education Assistant',
        },
        body: JSON.stringify({
            model: process.env.OPENROUTER_MODEL || 'anthropic/claude-haiku-4-5',
            messages: [
                { role: 'system', content: systemPrompt },
                { role: 'user', content: message.trim().slice(0, 2000) },
            ],
            max_tokens: 1500,
        }),
    });

    if (!res.ok) return null;
    const data = await res.json();
    return data.choices?.[0]?.message?.content || null;
}

module.exports = function createChatHandler(mode) {
    return async function chatHandler(req, res) {
        const { message, page } = req.body;

        if (!message || typeof message !== 'string') {
            return res.status(400).json({ error: 'Message is required.' });
        }

        const trimmedMsg = message.trim().slice(0, 2000);
        const trimmedPage = (page || 'Unknown Page').trim();

        //try the local model first to avoid hitting the api key on every request
        const localReply = await tryLocalModel(trimmedMsg, trimmedPage, mode);
        if (localReply) {
            return res.json({ response: localReply, source: 'local-model' });
        }

        //local model unavailable, fall back to openrouter if an api key is configured
        const apiKey = process.env.OPENROUTER_API_KEY;
        if (!apiKey) {
            return res.status(503).json({
                error: 'Local model server is not running. Start it with: cd chatbot/model && python serve.py\n\nAlternatively add OPENROUTER_API_KEY to .env for the cloud fallback.',
            });
        }

        try {
            const cloudReply = await tryOpenRouter(trimmedMsg, trimmedPage, mode, apiKey);
            if (cloudReply) {
                return res.json({ response: cloudReply, source: 'openrouter' });
            }
            return res.status(502).json({ error: 'No response from AI service.' });
        } catch (err) {
            console.error('Chat handler error:', err.message);
            return res.status(500).json({ error: 'Failed to reach AI service.' });
        }
    };
};
