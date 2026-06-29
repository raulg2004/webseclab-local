const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAuthenticated } = require('../middleware/auth');

//sql injection via search keyword - attacker can union-select from any table
router.get('/', isAuthenticated, async (req, res) => {
    try {
        const keyword = req.query.keyword || '';

        if (!keyword) {
            return res.render('search', { results: [], keyword: '' });
        }

        const results = await db.searchPosts(keyword);

        res.render('search', { results: results, keyword: keyword });
    } catch (error) {
        //raw sql error sent to client, revealing table structure
        res.status(500).send(`Search error: ${error.message}`);
    }
});

module.exports = router;
