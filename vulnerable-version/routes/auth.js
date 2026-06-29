const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAuthenticated } = require('../middleware/auth');
const { recordExploit } = require('../../cvss-dashboard/routes/exploit-detect');

//common sql metacharacters used in login-bypass payloads
const SQL_INJECTION_RE = /['";]|--|\bOR\b|\bUNION\b|\bSELECT\b/i;

router.get('/', (req, res) => {
    if (req.session && req.session.userId) {
        res.redirect('/dashboard');
    } else {
        res.redirect('/login');
    }
});

router.get('/login', (req, res) => {
    if (req.session && req.session.userId) {
        return res.redirect('/dashboard');
    }
    res.render('login', { error: null });
});

//no session regeneration after login, enabling session fixation
router.post('/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        //sql injection in getUserByCredentials, so username = "admin' --" bypasses the password check
        const user = await db.getUserByCredentials(username, password);

        if (user) {
            req.session.userId = user.id;
            req.session.username = user.username;
            req.session.isAdmin = (user.role === 'admin');

            //records the exploit if sql metacharacters were used to authenticate
            if (SQL_INJECTION_RE.test(username)) {
                recordExploit(req, 'sql_injection_login', 'Login Page', {
                    payload: username,
                    note: `Logged in as ${user.username} using SQL injection`,
                });
            }

            console.log(`User ${user.username} logged in successfully`);
            res.redirect('/dashboard');
        } else {
            res.render('login', { error: 'Invalid username or password' });
        }
    } catch (error) {
        //raw error message sent to client, leaking query structure
        res.status(500).send(`Database error: ${error.message}`);
    }
});

router.get('/register', (req, res) => {
    res.render('register', { error: null });
});

//no password strength enforcement and password stored in plaintext
router.post('/register', async (req, res) => {
    try {
        const { username, email, password } = req.body;

        const result = await db.createUser(username, email, password);

        console.log(`New user registered: ${username}`);
        res.redirect('/login');
    } catch (error) {
        //unique constraint error reveals which field already exists
        if (error.message.includes('UNIQUE')) {
            res.render('register', { error: 'Username or email already exists' });
        } else {
            res.status(500).send(`Registration error: ${error.message}`);
        }
    }
});

router.get('/dashboard', isAuthenticated, async (req, res) => {
    try {
        const posts = await db.getAllPosts();
        const user = await db.getUserById(req.session.userId);

        res.render('dashboard', {
            user: user,
            posts: posts,
            isAdmin: req.session.isAdmin
        });
    } catch (error) {
        res.status(500).send(`Error loading dashboard: ${error.message}`);
    }
});

//starts a session for the seeded guest user (powers the "continue as guest" button)
router.get('/guest-login', async (req, res) => {
    try {
        const guest = await db.getUserByUsername('guest');
        if (!guest) {
            return res.redirect('/login');
        }
        req.session.userId = guest.id;
        req.session.username = 'Guest';
        req.session.isAdmin = false;
        req.session.isGuest = true;
        res.redirect('/dashboard');
    } catch (error) {
        res.redirect('/login');
    }
});

router.get('/logout', (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            console.error('Error destroying session:', err);
        }
        res.redirect('/login');
    });
});

module.exports = router;
