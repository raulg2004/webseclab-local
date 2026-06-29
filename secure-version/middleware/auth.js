const bcrypt = require('bcrypt');

//re-fetches the user from the database to catch deleted accounts that still have active sessions
async function isAuthenticated(req, res, next) {
    if (!req.session || !req.session.userId) {
        return res.redirect('/login');
    }

    const db = require('../db/queries');
    try {
        const user = await db.getUserById(req.session.userId);
        if (!user) {
            //session points to a deleted account, so invalidate it immediately
            req.session.destroy();
            return res.redirect('/login');
        }

        req.user = user;
        next();
    } catch (error) {
        console.error('authentication error:', error);
        res.status(500).send('authentication error');
    }
}

//checks role from database on every request, so a revoked admin cannot rely on a stale session
async function isAdmin(req, res, next) {
    if (!req.session || !req.session.userId) {
        return res.status(403).render('error', {
            message: 'access denied - admin only',
            error: { status: 403 },
            csrfToken: req.csrfToken ? req.csrfToken() : null
        });
    }

    const db = require('../db/queries');
    try {
        const user = await db.getUserById(req.session.userId);

        //role is read from the database, not from the session, to prevent session tampering
        if (!user || user.role !== 'admin') {
            return res.status(403).render('error', {
                message: 'access denied - admin only',
                error: { status: 403 },
                csrfToken: req.csrfToken ? req.csrfToken() : null
            });
        }

        req.user = user;
        next();
    } catch (error) {
        console.error('authorization error:', error);
        res.status(500).send('authorization error');
    }
}

//blocks guest sessions from reaching write or interactive routes, letting them view but not act
function isNotGuest(req, res, next) {
    if (req.session && req.session.isGuest) {
        return res.status(403).render('error', {
            message: 'guests cannot perform this action — please login or register to continue',
            error: { status: 403 },
            csrfToken: req.csrfToken ? req.csrfToken() : null
        });
    }
    next();
}

//factory that returns an ownership-checking middleware for any resource type
function ownsResource(resourceUserIdGetter) {
    return async (req, res, next) => {
        try {
            const resourceUserId = await resourceUserIdGetter(req);

            if (req.session.userId !== resourceUserId) {
                return res.status(403).render('error', {
                    message: 'access denied - you do not own this resource',
                    error: { status: 403 },
                    csrfToken: req.csrfToken ? req.csrfToken() : null
                });
            }

            next();
        } catch (error) {
            console.error('ownership check error:', error);
            res.status(500).send('authorization error');
        }
    };
}

module.exports = {
    isAuthenticated,
    isAdmin,
    isNotGuest,
    ownsResource
};
