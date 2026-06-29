require('dotenv').config({ path: require('path').join(__dirname, '.env') });

const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const path = require('path');
const { spawn } = require('child_process');

const app = express();
const PORT = 3001;

console.log('Initializing VULNERABLE version...');

const db = require('./config/database');
db.initialize();

//no csrf, helmet, or content-security-policy applied here
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(cookieParser());

//hardcoded secret and no https requirement makes session trivially hijackable
app.use(session({
    secret: 'weak-secret-key',
    resave: false,
    saveUninitialized: true,
    cookie: {
        secure: false,
        httpOnly: false, //accessible to javascript, so xss can steal the cookie
        maxAge: 365 * 24 * 60 * 60 * 1000 //year-long session never expires naturally
    }
}));

//widget assets served from shared directory so both app versions can use them
app.use('/chatbot', express.static(path.join(__dirname, '../chatbot/widget')));
app.use('/cvss', express.static(path.join(__dirname, '../cvss-dashboard/widget')));

//passes exploit count to every view so the badge renders without a separate query
app.use((req, res, next) => {
    res.locals.exploitCount = (req.session && req.session.exploits)
        ? req.session.exploits.length
        : 0;
    next();
});

//two view directories let the exploit-log template live in the dashboard package
app.set('view engine', 'ejs');
app.set('views', [
    path.join(__dirname, 'views'),
    path.join(__dirname, '../cvss-dashboard/widget'),
]);

//uploads are publicly accessible with no authentication or directory listing protection
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

app.use('/', require('./routes/auth'));
app.use('/posts', require('./routes/posts'));
app.use('/comments', require('./routes/comments'));
app.use('/profile', require('./routes/profile'));
app.use('/upload', require('./routes/upload'));
app.use('/search', require('./routes/search'));
app.use('/admin', require('./routes/admin'));

const createChatHandler = require('../chatbot/routes/chat');
app.post('/api/chat', createChatHandler('vulnerable'));

const { isAuthenticated } = require('./middleware/auth');
const registerExploitLog = require('../cvss-dashboard/routes/exploit-log');
registerExploitLog(app, isAuthenticated);

//stack trace sent to client, leaking internal paths and library versions
app.use((err, req, res, next) => {
    console.error(err.stack);
    res.status(500).send(`
        <h1>Error occurred!</h1>
        <p><strong>Message:</strong> ${err.message}</p>
        <p><strong>Stack trace:</strong></p>
        <pre>${err.stack}</pre>
    `);
});

app.use((req, res) => {
    res.status(404).render('error', {
        message: 'Page not found',
        error: { status: 404 }
    });
});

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

app.listen(PORT, () => {
    console.log(`Vulnerable version running: http://localhost:${PORT}`);
    if (!process.env.OPENROUTER_API_KEY) {
        console.warn('OPENROUTER_API_KEY not set — AI chatbot needs local model or api key');
    } else {
        console.log('AI chatbot cloud fallback: ready');
    }
    tryChatbotServer();
});

module.exports = app;
