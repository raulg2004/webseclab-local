const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAuthenticated, isNotGuest } = require('../middleware/auth');
const { comment, handleValidationErrors } = require('../middleware/validation');
const DOMPurify = require('isomorphic-dompurify');

//dompurify strips all html from comments so stored xss is not possible
router.post('/create', isAuthenticated, isNotGuest, comment, handleValidationErrors, async (req, res) => {
    try {
        const { post_id, comment } = req.body;
        const userId = req.session.userId;

        //no html tags allowed in comments, plain text only
        const sanitizedComment = DOMPurify.sanitize(comment, {
            ALLOWED_TAGS: [],
            ALLOWED_ATTR: []
        });

        await db.createComment(post_id, userId, sanitizedComment);

        db.logSecurityEvent(userId, 'comment_created', req.ip, req.get('user-agent'), { postId: post_id });

        res.redirect(`/posts/${post_id}`);
    } catch (error) {
        console.error('Comment creation error:', error);
        res.status(500).render('error', {
            message: 'Error adding comment',
            error: { status: 500 },
            csrfToken: req.csrfToken ? req.csrfToken() : null
        });
    }
});

module.exports = router;
