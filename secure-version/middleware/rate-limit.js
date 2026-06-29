const rateLimit = require('express-rate-limit');

//general limiter applied to all routes to slow dos and enumeration attempts
const generalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    message: 'Too many requests from this IP, please try again later.',
    standardHeaders: true,
    legacyHeaders: false,
});

//stricter limit on auth routes to slow credential brute-force attacks.
//every attempt is counted: a failed login renders the page with HTTP 200, so
//skipSuccessfulRequests would (wrongly) skip failures and the limit would never trigger
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: 'Too many login attempts, please try again later.',
    standardHeaders: true,
    legacyHeaders: false,
});

module.exports = generalLimiter;
module.exports.authLimiter = authLimiter;
