const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAuthenticated } = require('../middleware/auth');
const { search, handleValidationErrors } = require('../middleware/validation');
const DOMPurify = require('isomorphic-dompurify');

//dompurify sanitizes the keyword and the db query uses parameterized binding, preventing sql injection
router.get('/', isAuthenticated, search, handleValidationErrors, async (req, res) => {
    try {
        const keyword = req.query.keyword || '';

        if (!keyword) {
            return res.render('search', {
                results: [],
                keyword: '',
                csrfToken: req.csrfToken()
            });
        }

        //strips any html tags from keyword before it reaches the database query
        const sanitizedKeyword = DOMPurify.sanitize(keyword, { ALLOWED_TAGS: [] });

        const results = await db.searchPosts(sanitizedKeyword);

        db.logSecurityEvent(req.session.userId, 'search_performed', req.ip, req.get('user-agent'), { keyword: sanitizedKeyword });

        res.render('search', {
            results: results,
            keyword: sanitizedKeyword,
            csrfToken: req.csrfToken()
        });
    } catch (error) {
        console.error('Search error:', error);
        res.status(500).render('error', {
            message: 'An error occurred during search',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

module.exports = router;
