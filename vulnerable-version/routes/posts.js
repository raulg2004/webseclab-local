const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAuthenticated } = require('../middleware/auth');
const { recordExploit } = require('../../cvss-dashboard/routes/exploit-detect');

//detects common xss patterns so the exploit-log can record them
const XSS_RE = /<script|javascript:|onerror\s*=|onload\s*=|<iframe|<img[^>]+onerror/i;

router.get('/', isAuthenticated, async (req, res) => {
    try {
        const posts = await db.getAllPosts();
        res.render('posts-list', { posts });
    } catch (error) {
        res.status(500).send(`Error: ${error.message}`);
    }
});

//must be defined before /:id to prevent the pattern matching "create" as an id
router.get('/create', isAuthenticated, (req, res) => {
    res.render('post-create', { error: null });
});

router.get('/:id', isAuthenticated, async (req, res) => {
    try {
        const postId = req.params.id;

        const post = await db.getPostById(postId);
        const comments = await db.getCommentsByPostId(postId);

        if (!post) {
            return res.status(404).send('Post not found');
        }

        res.render('post-view', {
            post: post,
            comments: comments,
            currentUserId: req.session.userId
        });
    } catch (error) {
        res.status(500).send(`Error: ${error.message}`);
    }
});

router.get('/view/:id', isAuthenticated, async (req, res) => {
    try {
        const postId = req.params.id;
        const post = await db.getPostById(postId);
        const comments = await db.getCommentsByPostId(postId);

        if (!post) {
            return res.status(404).send('Post not found');
        }

        res.render('post-view', {
            post: post,
            comments: comments,
            currentUserId: req.session.userId
        });
    } catch (error) {
        res.status(500).send(`Error: ${error.message}`);
    }
});

//stored xss, so no html escaping before saving to database
router.post('/create', isAuthenticated, async (req, res) => {
    try {
        const { title, content } = req.body;
        const userId = req.session.userId;

        if (!title || title.trim().length === 0) {
            return res.render('post-create', { error: 'Title cannot be empty' });
        }
        if (!content || content.trim().length === 0) {
            return res.render('post-create', { error: 'Content cannot be empty' });
        }

        //records the exploit before saving so the log captures the raw payload
        if (XSS_RE.test(content) || XSS_RE.test(title)) {
            recordExploit(req, 'stored_xss_post', 'View Post', {
                payload: (title + ' ' + content).substring(0, 120),
                note: 'XSS payload stored in post — executes for every user who views the post',
            });
        }

        await db.createPost(userId, title, content);
        res.redirect('/dashboard');
    } catch (error) {
        res.render('post-create', { error: error.message });
    }
});

//idor - any logged-in user can open the edit form for a post they do not own
router.get('/edit/:id', isAuthenticated, async (req, res) => {
    try {
        const postId = req.params.id;
        const post = await db.getPostById(postId);

        if (!post) {
            return res.status(404).send('Post not found');
        }

        //no ownership check, so changing the id in the url is enough to edit someone else's post
        if (post.user_id !== req.session.userId) {
            recordExploit(req, 'idor_edit_post', 'Edit Post', {
                payload: `GET /posts/edit/${postId} — accessing post owned by user_id ${post.user_id}`,
                note: `IDOR: user ${req.session.userId} opened edit form for post owned by ${post.user_id}`,
            });
        }

        res.render('post-edit', { post: post, error: null });
    } catch (error) {
        res.status(500).send(`Error: ${error.message}`);
    }
});

//idor - ownership is never verified so any user can overwrite any post
router.post('/edit/:id', isAuthenticated, async (req, res) => {
    try {
        const postId = req.params.id;
        const { title, content } = req.body;

        if (!title || title.trim().length === 0) {
            const post = await db.getPostById(postId);
            return res.render('post-edit', { post, error: 'Title cannot be empty' });
        }
        if (!content || content.trim().length === 0) {
            const post = await db.getPostById(postId);
            return res.render('post-edit', { post, error: 'Content cannot be empty' });
        }

        //records the idor before applying the update so the original owner id is still in the record
        const post = await db.getPostById(postId);
        if (post && post.user_id !== req.session.userId) {
            recordExploit(req, 'idor_edit_post_submit', 'Edit Post', {
                payload: `POST /posts/edit/${postId} — overwriting post owned by user_id ${post.user_id}`,
                note: `IDOR: user ${req.session.userId} modified post owned by ${post.user_id}`,
            });
        }

        await db.updatePost(postId, title, content);
        res.redirect('/dashboard');
    } catch (error) {
        res.status(500).send(`Error: ${error.message}`);
    }
});

//idor - no ownership check, any authenticated user can delete any post
router.post('/delete/:id', isAuthenticated, async (req, res) => {
    try {
        const postId = req.params.id;

        await db.deletePost(postId);
        res.redirect('/dashboard');
    } catch (error) {
        res.status(500).send(`Error: ${error.message}`);
    }
});

module.exports = router;
