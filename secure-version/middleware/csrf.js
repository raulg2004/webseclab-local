const csrf = require('csurf');

//token stored in session rather than a cookie to avoid double-submit vulnerabilities
const csrfProtection = csrf({
    cookie: false
});

module.exports = csrfProtection;
