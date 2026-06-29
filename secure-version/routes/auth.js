const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAuthenticated } = require('../middleware/auth');
const { authLimiter } = require('../middleware/rate-limit');
const { register, login, handleValidationErrors } = require('../middleware/validation');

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
    res.render('login', {
        error: null,
        csrfToken: req.csrfToken()
    });
});

//rate limited, validated, and session is regenerated after login to prevent session fixation
router.post('/login',
    authLimiter,
    login,
    handleValidationErrors,
    async (req, res) => {
        try {
            const { username, password } = req.body;

            //parameterized query with bcrypt comparison, safe against sql injection and timing attacks
            const user = await db.getUserByCredentials(username, password);

            if (user) {
                //new session id issued after login so a pre-auth session id cannot be reused
                req.session.regenerate((err) => {
                    if (err) {
                        console.error('Session regeneration error:', err);
                        return res.status(500).send('Login error');
                    }

                    req.session.userId = user.id;
                    req.session.username = user.username;
                    req.session.isAdmin = (user.role === 'admin');

                    db.logSecurityEvent(user.id, 'login_success', req.ip, req.get('user-agent'), {});

                    console.log(`User ${user.username} logged in successfully`);
                    res.redirect('/dashboard');
                });
            } else {
                //failed attempt logged for intrusion detection, but no detail returned to the client
                db.logSecurityEvent(null, 'login_failed', req.ip, req.get('user-agent'), { username });

                res.render('login', {
                    error: 'Invalid username or password',
                    csrfToken: req.csrfToken()
                });
            }
        } catch (error) {
            console.error('Login error:', error);
            res.status(500).render('error', {
                message: 'An error occurred during login',
                error: { status: 500 },
                csrfToken: req.csrfToken()
            });
        }
    }
);

router.get('/register', (req, res) => {
    res.render('register', {
        error: null,
        csrfToken: req.csrfToken()
    });
});

//rate limited and validated before the handler runs
router.post('/register',
    authLimiter,
    register,
    handleValidationErrors,
    async (req, res) => {
        try {
            const { username, email, password } = req.body;

            //bcrypt hashing happens inside createUser, so plaintext never persists
            const result = await db.createUser(username, email, password);

            db.logSecurityEvent(result.id, 'user_registered', req.ip, req.get('user-agent'), {});

            console.log(`New user registered: ${username}`);
            res.redirect('/login');
        } catch (error) {
            //generic message avoids revealing whether username or email was the conflict
            if (error.message && error.message.includes('UNIQUE')) {
                res.render('register', {
                    error: 'Username or email already exists',
                    csrfToken: req.csrfToken()
                });
            } else {
                console.error('Registration error:', error);
                res.render('register', {
                    error: 'Registration failed. Please try again.',
                    csrfToken: req.csrfToken()
                });
            }
        }
    }
);

router.get('/dashboard', isAuthenticated, async (req, res) => {
    try {
        const posts = await db.getAllPosts();
        const user = await db.getUserById(req.session.userId);

        res.render('dashboard', {
            user: user,
            posts: posts,
            isAdmin: req.session.isAdmin,
            csrfToken: req.csrfToken()
        });
    } catch (error) {
        console.error('Dashboard error:', error);
        res.status(500).render('error', {
            message: 'Error loading dashboard',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

//finds the seeded guest user and starts a read-only session marked with isGuest: true
router.get('/guest-login', async (req, res) => {
    try {
        const guest = await db.getUserByUsername('guest');
        if (!guest) {
            return res.redirect('/login');
        }
        req.session.regenerate((err) => {
            if (err) return res.redirect('/login');
            req.session.userId = guest.id;
            req.session.username = 'Guest';
            req.session.isAdmin = false;
            req.session.isGuest = true;
            res.redirect('/dashboard');
        });
    } catch (error) {
        res.redirect('/login');
    }
});

router.get('/logout', (req, res) => {
    const userId = req.session.userId;

    req.session.destroy((err) => {
        if (err) {
            console.error('Error destroying session:', err);
        } else {
            if (userId) {
                db.logSecurityEvent(userId, 'logout', req.ip, req.get('user-agent'), {});
            }
        }
        res.redirect('/login');
    });
});

module.exports = router;
