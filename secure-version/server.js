require('dotenv').config({ path: require('path').join(__dirname, '.env') });

const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const path = require('path');
const { spawn } = require('child_process');
const helmet = require('helmet');

const app = express();
const PORT = 3002;

//behind Traefik (which terminates TLS), trust the first proxy so Express sees the
//request as https; without this the Secure session cookie is never set in production
app.set('trust proxy', 1);

console.log('Initializing SECURE version...');

const db = require('./config/database');
db.initialize();

//helmet sets csp, hsts, and other headers to block common injection and sniffing attacks
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", "https://fonts.googleapis.com"],
            scriptSrc: ["'self'"],
            imgSrc: ["'self'", "data:"],
            fontSrc: ["'self'", "https://fonts.gstatic.com"],
        },
    },
    hsts: {
        maxAge: 31536000,
        includeSubDomains: true,
        preload: true
    }
}));

//size limits prevent large-payload dos attacks
app.use(bodyParser.urlencoded({ extended: true, limit: '1mb' }));
app.use(bodyParser.json({ limit: '1mb' }));
app.use(cookieParser());

//session secret from env, httpOnly cookie, short maxAge, and sameSite all reduce attack surface
app.use(session({
    secret: process.env.SESSION_SECRET || 'change-this-in-production-use-env-variable',
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: process.env.COOKIE_SECURE === 'true', //only true when running behind https
        httpOnly: true, //javascript cannot read the cookie, so xss cannot steal it
        maxAge: 3600000, //session expires after one hour
        sameSite: 'strict' //cookie not sent on cross-site requests, mitigating csrf
    },
    name: 'sessionId' //avoids revealing the session library in use
}));

//widget assets are same-origin so they pass the scriptSrc: ["'self'"] csp directive
app.use('/chatbot', express.static(path.join(__dirname, '../chatbot/widget')));

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.static(path.join(__dirname, 'public')));

//uploads are not served statically - access goes through the route handler for authorization
//app.use('/uploads', ...) - intentionally omitted

//rate limiting applied globally to slow brute-force and dos attempts
const rateLimitMiddleware = require('./middleware/rate-limit');
app.use(rateLimitMiddleware);

//csrf middleware skipped for multipart upload and ai chat because they use their own token handling
const csrfMiddleware = require('./middleware/csrf');
app.use((req, res, next) => {
    const skipCsrf =
        (req.path === '/upload' && req.method === 'POST') ||
        (req.path === '/api/chat' && req.method === 'POST');
    if (skipCsrf) return next();
    csrfMiddleware(req, res, next);
});

const securityHeaders = require('./middleware/security-headers');
app.use(securityHeaders);

app.use('/', require('./routes/auth'));
app.use('/posts', require('./routes/posts'));
app.use('/comments', require('./routes/comments'));
app.use('/profile', require('./routes/profile'));
app.use('/upload', require('./routes/upload'));
app.use('/search', require('./routes/search'));
app.use('/admin', require('./routes/admin'));

const createChatHandler = require('../chatbot/routes/chat');
app.post('/api/chat', createChatHandler('secure'));

//generic message prevents leaking stack traces or internal paths to the client
app.use((err, req, res, next) => {
    console.error('Error occurred:', {
        message: err.message,
        path: req.path,
        method: req.method,
        timestamp: new Date().toISOString()
    });

    res.status(err.status || 500).render('error', {
        message: 'An error occurred',
        error: { status: err.status || 500 },
        csrfToken: req.csrfToken ? req.csrfToken() : null
    });
});

app.use((req, res) => {
    res.status(404).render('error', {
        message: 'Page not found',
        error: { status: 404 },
        csrfToken: req.csrfToken ? req.csrfToken() : null
    });
});

//seed accounts on first run, bcrypt-hashed via createUser; skips users that already exist
async function ensureSeededUsers() {
    const dbQueries = require('./db/queries');
    const seed = [
        { username: 'admin', email: 'admin@example.com', password: 'Admin@12345', role: 'admin' },
        { username: 'raul', email: 'raul@example.com', password: 'Password@123', role: 'user' },
        { username: 'luca', email: 'luca@example.com', password: 'Password@123', role: 'user' },
        { username: 'guest', email: 'guest@local', password: 'guest', role: 'user' },
    ];
    for (const u of seed) {
        try {
            const existing = await dbQueries.getUserByUsername(u.username);
            if (!existing) {
                await dbQueries.createUser(u.username, u.email, u.password, u.role);
                console.log(`seeded user: ${u.username}`);
            }
        } catch (err) {
            console.log(`seed skipped for ${u.username}: ${err.message}`);
        }
    }
}

//starts the flask inference server (serve.py) in the background
function tryChatbotServer() {
    const modelDir = path.join(__dirname, '..', 'chatbot', 'model');
    //serve.py is a small RAG server that calls a local Ollama model (no local weights).
    //skip spawning if one is already listening on 5001 (e.g. started via run-ai.sh)
    const probe = require('net').connect(5001, '127.0.0.1');
    probe.once('connect', () => {
        probe.destroy();
        console.log('chatbot model server already running on port 5001 — reusing it');
    });
    probe.once('error', () => {
        const child = spawn('python3', ['serve.py'], {
            cwd: modelDir,
            detached: true,
            stdio: 'ignore',
        });
        child.unref();
        console.log('chatbot model server starting on port 5001');
    });
}

async function ensureSeededPosts() {
    const dbQueries = require('./db/queries');
    try {
        const existing = await dbQueries.getAllPosts();
        if (existing.length > 0) return;
        const admin = await dbQueries.getUserByUsername('admin');
        if (!admin) return;
        const posts = [
            { title: 'Welcome to the Security Lab', content: 'This platform is a hands-on security education environment. Explore the vulnerable version to learn how attacks work, and the secure version to see how they are prevented. Use the AI Security Tutor for hints and explanations.' },
            { title: 'SQL Injection: How It Works', content: 'SQL injection is one of the most common and dangerous web vulnerabilities. It occurs when user input is directly concatenated into SQL queries. In this lab you can try: username admin\'-- in the login form of the vulnerable version to bypass authentication entirely. The secure version prevents this with parameterized queries.' },
            { title: 'Cross-Site Scripting (XSS)', content: 'XSS attacks inject malicious scripts into pages viewed by other users. In the vulnerable version, try posting a comment containing <script>alert("XSS")</script> and see it execute when the page loads. The secure version sanitizes all input with DOMPurify before storing it.' },
        ];
        for (const p of posts) {
            await dbQueries.createPost(admin.id, p.title, p.content);
            console.log(`seeded post: ${p.title}`);
        }
    } catch (err) {
        console.log(`post seed skipped: ${err.message}`);
    }
}

app.listen(PORT, async () => {
    console.log(`Secure version running: http://localhost:${PORT}`);
    if (!process.env.OPENROUTER_API_KEY) {
        console.warn('OPENROUTER_API_KEY not set — AI chatbot needs local model or api key');
    } else {
        console.log('AI chatbot cloud fallback: ready');
    }
    await ensureSeededUsers();
    await ensureSeededPosts();
    tryChatbotServer();
});

module.exports = app;
