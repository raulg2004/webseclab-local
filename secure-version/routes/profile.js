const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAuthenticated, isNotGuest } = require('../middleware/auth');
const { register, handleValidationErrors } = require('../middleware/validation');

//email is only exposed to the profile owner or an admin, not to all authenticated users
router.get('/:username', isAuthenticated, async (req, res) => {
    try {
        const username = req.params.username;

        const profileUser = await db.getUserByUsername(username);

        if (!profileUser) {
            return res.status(404).render('error', {
                message: 'User not found',
                error: { status: 404 },
                csrfToken: req.csrfToken()
            });
        }

        const allPosts = await db.getAllPosts();
        const posts = allPosts.filter(post => post.user_id === profileUser.id);

        //showEmail controls whether the template renders the address, limiting data exposure
        const showEmail = (req.session.userId === profileUser.id) || req.session.isAdmin;

        res.render('profile', {
            profileUser: profileUser,
            posts: posts,
            canEdit: (req.session.userId === profileUser.id),
            showEmail: showEmail,
            csrfToken: req.csrfToken()
        });
    } catch (error) {
        console.error('Profile view error:', error);
        res.status(500).render('error', {
            message: 'Error loading profile',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

//ownership enforced before the edit form is shown, preventing idor
router.get('/:username/edit', isAuthenticated, isNotGuest, async (req, res) => {
    try {
        const username = req.params.username;
        const user = await db.getUserByUsername(username);

        if (!user) {
            return res.status(404).render('error', {
                message: 'User not found',
                error: { status: 404 },
                csrfToken: req.csrfToken()
            });
        }

        //strict equality on id prevents type-coercion bypass used in the vulnerable version
        if (req.session.userId !== user.id) {
            return res.status(403).render('error', {
                message: 'Access denied - You can only edit your own profile',
                error: { status: 403 },
                csrfToken: req.csrfToken()
            });
        }

        res.render('profile-edit', {
            user: user,
            error: null,
            csrfToken: req.csrfToken()
        });
    } catch (error) {
        console.error('Profile edit page error:', error);
        res.status(500).render('error', {
            message: 'Error loading profile',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

//ownership re-verified on submit so the check cannot be bypassed by crafting a direct POST
router.post('/:username/edit', isAuthenticated, isNotGuest, async (req, res) => {
    try {
        const username = req.params.username;
        const { email, password } = req.body;

        const user = await db.getUserByUsername(username);
        if (!user) {
            return res.status(404).render('error', {
                message: 'User not found',
                error: { status: 404 },
                csrfToken: req.csrfToken()
            });
        }

        //strict equality on id prevents type-coercion bypass
        if (req.session.userId !== user.id) {
            return res.status(403).render('error', {
                message: 'Access denied - You can only edit your own profile',
                error: { status: 403 },
                csrfToken: req.csrfToken()
            });
        }

        if (password && password.length > 0) {
            //minimum length check before updateUserProfile, which bcrypt-hashes the value
            if (password.length < 8) {
                return res.render('profile-edit', {
                    user: user,
                    error: 'Password must be at least 8 characters long',
                    csrfToken: req.csrfToken()
                });
            }

            await db.updateUserProfile(user.id, email, password);
        } else {
            await db.updateUserEmail(user.id, email);
        }

        db.logSecurityEvent(user.id, 'profile_updated', req.ip, req.get('user-agent'), {});

        res.redirect(`/profile/${username}`);
    } catch (error) {
        console.error('Profile update error:', error);
        const user = await db.getUserByUsername(req.params.username);
        res.render('profile-edit', {
            user: user,
            error: 'Failed to update profile',
            csrfToken: req.csrfToken()
        });
    }
});

module.exports = router;
