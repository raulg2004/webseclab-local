const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAuthenticated } = require('../middleware/auth');

//broken access control - isAuthenticated is used instead of isAdmin, so any logged-in user reaches this panel
router.get('/', isAuthenticated, async (req, res) => {
    try {
        const users = await db.getAllUsers();
        const posts = await db.getAllPosts();

        res.render('admin', {
            users: users,
            posts: posts,
            currentUser: req.session.username
        });
    } catch (error) {
        res.status(500).send(`Admin error: ${error.message}`);
    }
});

module.exports = router;
