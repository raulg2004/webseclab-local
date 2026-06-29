const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAdmin } = require('../middleware/auth');

//isAdmin re-fetches the role from the database on every request, preventing session-based privilege escalation
router.get('/', isAdmin, async (req, res) => {
    try {
        const users = await db.getAllUsers();
        const posts = await db.getAllPosts();

        res.render('admin', {
            users: users,
            posts: posts,
            currentUser: req.session.username,
            csrfToken: req.csrfToken()
        });
    } catch (error) {
        console.error('Admin panel error:', error);
        res.status(500).render('error', {
            message: 'Error loading admin panel',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

module.exports = router;
