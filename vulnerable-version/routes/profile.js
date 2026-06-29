const express = require('express');
const router = express.Router();
const db = require('../db/queries');
const { isAuthenticated } = require('../middleware/auth');
const { recordExploit } = require('../../cvss-dashboard/routes/exploit-detect');

//idor - any logged-in user can view any profile by changing the username in the url
router.get('/:username', isAuthenticated, async (req, res) => {
    try {
        const username = req.params.username;

        const profileUser = await db.getUserByUsername(username);

        if (!profileUser) {
            return res.status(404).send('User not found');
        }

        const allPosts = await db.getAllPosts();
        const posts = allPosts.filter(post => post.user_id === profileUser.id);

        //email address is exposed to all authenticated users, not just the owner
        res.render('profile', {
            profileUser: profileUser,
            posts: posts,
            canEdit: (req.session.userId == profileUser.id)
        });
    } catch (error) {
        res.status(500).send(`Error: ${error.message}`);
    }
});

//idor - no ownership check before rendering the edit form
router.get('/:username/edit', isAuthenticated, async (req, res) => {
    try {
        const username = req.params.username;

        const user = await db.getUserByUsername(username);

        if (!user) {
            return res.status(404).send('User not found');
        }

        //records the idor if the requesting user is not the profile owner
        if (req.session.userId !== user.id) {
            recordExploit(req, 'idor_view_edit_profile', 'Edit Profile', {
                payload: `GET /profile/${username}/edit — accessing edit form for another user`,
                note: `IDOR: user ${req.session.userId} opened edit form for ${username} (id ${user.id})`,
            });
        }

        res.render('profile-edit', { user: user, error: null });
    } catch (error) {
        res.status(500).send(`Error: ${error.message}`);
    }
});

//idor - any user can modify any other user's email or password
router.post('/:username/edit', isAuthenticated, async (req, res) => {
    try {
        const username = req.params.username;
        const { email, password } = req.body;

        const user = await db.getUserByUsername(username);
        if (!user) {
            return res.status(404).send('User not found');
        }

        //records the idor before the update so the target account id is still available
        if (req.session.userId !== user.id) {
            recordExploit(req, 'idor_modify_profile', 'Edit Profile', {
                payload: `POST /profile/${username}/edit — modifying account of user ${username}`,
                note: `IDOR: user ${req.session.userId} changed data on account ${username} (id ${user.id})`,
            });
        }

        if (password && password.length > 0) {
            //plaintext password storage - no hashing applied
            await db.updateUserProfile(user.id, email, password);
        } else {
            await db.updateUserEmail(user.id, email);
        }

        res.redirect(`/profile/${username}`);
    } catch (error) {
        const user = await db.getUserByUsername(req.params.username);
        res.render('profile-edit', { user: user, error: error.message });
    }
});

module.exports = router;
