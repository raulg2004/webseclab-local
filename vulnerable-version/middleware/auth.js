//session presence is the only check, no database verification of the user
function isAuthenticated(req, res, next) {
    if (req.session && req.session.userId) {
        return next();
    }
    res.redirect('/login');
}

//trusts the session-stored isAdmin flag without re-checking the database role
function isAdmin(req, res, next) {
    if (req.session && req.session.isAdmin) {
        return next();
    }
    res.status(403).send('Forbidden');
}

module.exports = {
    isAuthenticated,
    isAdmin
};
