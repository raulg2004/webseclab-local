const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAuthenticated, isNotGuest } = require('../middleware/auth');
const { post, idParam, handleValidationErrors } = require('../middleware/validation');
const DOMPurify = require('isomorphic-dompurify');

router.get('/', isAuthenticated, async (req, res) => {
    try {
        const posts = await db.getAllPosts();
        res.render('posts-list', {
            posts,
            csrfToken: req.csrfToken()
        });
    } catch (error) {
        console.error('Error fetching posts:', error);
        res.status(500).render('error', {
            message: 'Error loading posts',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

router.get('/create', isAuthenticated, isNotGuest, (req, res) => {
    res.render('post-create', {
        error: null,
        csrfToken: req.csrfToken()
    });
});

//dompurify strips all tags from title and only allows safe formatting tags in content
router.post('/create', isAuthenticated, isNotGuest, post, handleValidationErrors, async (req, res) => {
    try {
        const { title, content } = req.body;
        const userId = req.session.userId;

        if (!title || title.trim().length === 0) {
            return res.render('post-create', {
                error: 'Title cannot be empty',
                csrfToken: req.csrfToken()
            });
        }
        if (!content || content.trim().length === 0) {
            return res.render('post-create', {
                error: 'Content cannot be empty',
                csrfToken: req.csrfToken()
            });
        }

        //no tags allowed in title - prevents any html injection via the heading
        const sanitizedTitle = DOMPurify.sanitize(title, { ALLOWED_TAGS: [] });
        //limited tag whitelist allows basic formatting while blocking script injection
        const sanitizedContent = DOMPurify.sanitize(content, {
            ALLOWED_TAGS: ['p', 'br', 'strong', 'em', 'u', 'h1', 'h2', 'h3', 'ul', 'ol', 'li'],
            ALLOWED_ATTR: []
        });

        await db.createPost(userId, sanitizedTitle, sanitizedContent);

        db.logSecurityEvent(userId, 'post_created', req.ip, req.get('user-agent'), { title: sanitizedTitle });

        res.redirect('/dashboard');
    } catch (error) {
        console.error('Post creation error:', error);
        res.render('post-create', {
            error: 'Failed to create post',
            csrfToken: req.csrfToken()
        });
    }
});

router.get('/:id', isAuthenticated, idParam, handleValidationErrors, async (req, res) => {
    try {
        const postId = req.params.id;
        const post = await db.getPostById(postId);
        const comments = await db.getCommentsByPostId(postId);

        if (!post) {
            return res.status(404).render('error', {
                message: 'Post not found',
                error: { status: 404 },
                csrfToken: req.csrfToken()
            });
        }

        res.render('post-view', {
            post: post,
            comments: comments,
            currentUserId: req.session.userId,
            csrfToken: req.csrfToken()
        });
    } catch (error) {
        console.error('Error fetching post:', error);
        res.status(500).render('error', {
            message: 'Error loading post',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

router.get('/view/:id', isAuthenticated, idParam, handleValidationErrors, async (req, res) => {
    try {
        const postId = req.params.id;
        const post = await db.getPostById(postId);
        const comments = await db.getCommentsByPostId(postId);

        if (!post) {
            return res.status(404).render('error', {
                message: 'Post not found',
                error: { status: 404 },
                csrfToken: req.csrfToken()
            });
        }

        res.render('post-view', {
            post: post,
            comments: comments,
            currentUserId: req.session.userId,
            csrfToken: req.csrfToken()
        });
    } catch (error) {
        console.error('Error fetching post:', error);
        res.status(500).render('error', {
            message: 'Error loading post',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

//ownership verified before the edit form is shown, preventing idor via url manipulation
router.get('/edit/:id', isAuthenticated, isNotGuest, idParam, handleValidationErrors, async (req, res) => {
    try {
        const postId = req.params.id;
        const post = await db.getPostById(postId);

        if (!post) {
            return res.status(404).render('error', {
                message: 'Post not found',
                error: { status: 404 },
                csrfToken: req.csrfToken()
            });
        }

        //admins can edit any post; regular users may only edit their own
        if (post.user_id !== req.session.userId && req.session.isAdmin !== true) {
            return res.status(403).render('error', {
                message: 'Access denied - You can only edit your own posts',
                error: { status: 403 },
                csrfToken: req.csrfToken()
            });
        }

        res.render('post-edit', {
            post: post,
            error: null,
            csrfToken: req.csrfToken()
        });
    } catch (error) {
        console.error('Error loading post for edit:', error);
        res.status(500).render('error', {
            message: 'Error loading post',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

//ownership re-verified on submit so the check cannot be bypassed by crafting a direct POST
router.post('/edit/:id', isAuthenticated, isNotGuest, idParam, post, handleValidationErrors, async (req, res) => {
    try {
        const postId = req.params.id;
        const { title, content } = req.body;

        const existingPost = await db.getPostById(postId);
        if (!existingPost) {
            return res.status(404).render('error', {
                message: 'Post not found',
                error: { status: 404 },
                csrfToken: req.csrfToken()
            });
        }

        //admins can edit any post; regular users may only edit their own
        if (existingPost.user_id !== req.session.userId && req.session.isAdmin !== true) {
            return res.status(403).render('error', {
                message: 'Access denied - You can only edit your own posts',
                error: { status: 403 },
                csrfToken: req.csrfToken()
            });
        }

        if (!title || title.trim().length === 0) {
            return res.render('post-edit', {
                post: existingPost,
                error: 'Title cannot be empty',
                csrfToken: req.csrfToken()
            });
        }
        if (!content || content.trim().length === 0) {
            return res.render('post-edit', {
                post: existingPost,
                error: 'Content cannot be empty',
                csrfToken: req.csrfToken()
            });
        }

        //sanitized again on update so edited content cannot sneak in xss payloads
        const sanitizedTitle = DOMPurify.sanitize(title, { ALLOWED_TAGS: [] });
        const sanitizedContent = DOMPurify.sanitize(content, {
            ALLOWED_TAGS: ['p', 'br', 'strong', 'em', 'u', 'h1', 'h2', 'h3', 'ul', 'ol', 'li'],
            ALLOWED_ATTR: []
        });

        await db.updatePost(postId, sanitizedTitle, sanitizedContent);

        db.logSecurityEvent(req.session.userId, 'post_updated', req.ip, req.get('user-agent'), { postId });

        res.redirect('/dashboard');
    } catch (error) {
        console.error('Post update error:', error);
        res.status(500).render('error', {
            message: 'Error updating post',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

//ownership re-verified on submit so delete cannot be triggered by a crafted POST
router.post('/delete/:id', isAuthenticated, isNotGuest, idParam, handleValidationErrors, async (req, res) => {
    try {
        const postId = req.params.id;

        const post = await db.getPostById(postId);
        if (!post) {
            return res.status(404).render('error', {
                message: 'Post not found',
                error: { status: 404 },
                csrfToken: req.csrfToken()
            });
        }

        //admins can delete any post; regular users may only delete their own
        if (post.user_id !== req.session.userId && req.session.isAdmin !== true) {
            return res.status(403).render('error', {
                message: 'Access denied - You can only delete your own posts',
                error: { status: 403 },
                csrfToken: req.csrfToken()
            });
        }

        await db.deletePost(postId);

        db.logSecurityEvent(req.session.userId, 'post_deleted', req.ip, req.get('user-agent'), { postId });

        res.redirect('/dashboard');
    } catch (error) {
        console.error('Post deletion error:', error);
        res.status(500).render('error', {
            message: 'Error deleting post',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

module.exports = router;
