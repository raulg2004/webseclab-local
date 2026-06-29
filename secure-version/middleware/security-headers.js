
//adds security headers beyond what helmet covers by default
function securityHeaders(req, res, next) {
    //prevents the page being embedded in an iframe, blocking clickjacking
    res.setHeader('X-Frame-Options', 'DENY');

    //stops browsers from guessing content type, preventing mime-sniffing attacks
    res.setHeader('X-Content-Type-Options', 'nosniff');

    //activates the browser's built-in xss filter as a last-resort defence
    res.setHeader('X-XSS-Protection', '1; mode=block');

    //limits referrer data sent cross-origin to avoid leaking internal urls
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

    //disables geolocation, microphone, and camera access the app does not need
    res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');

    next();
}

module.exports = securityHeaders;
