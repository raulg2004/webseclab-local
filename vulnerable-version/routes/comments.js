const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAuthenticated } = require('../middleware/auth');
const { recordExploit } = require('../../cvss-dashboard/routes/exploit-detect');

//detects common xss patterns in comment text
const XSS_RE = /<script|javascript:|onerror\s*=|onload\s*=|<iframe|<img[^>]+onerror/i;

//stored xss, so no html escaping before saving, payload executes for every future viewer
router.post('/create', isAuthenticated, async (req, res) => {
    try {
        const { post_id, comment } = req.body;
        const userId = req.session.userId;

        //records before saving so the raw payload is captured in the exploit log
        if (XSS_RE.test(comment)) {
            recordExploit(req, 'stored_xss_comment', 'View Post', {
                payload: comment.substring(0, 120),
                note: 'XSS payload stored in comment — executes for all future viewers',
            });
        }

        await db.createComment(post_id, userId, comment);
        res.redirect(`/posts/view/${post_id}`);
    } catch (error) {
        res.status(500).send(`Error adding comment: ${error.message}`);
    }
});

module.exports = router;
