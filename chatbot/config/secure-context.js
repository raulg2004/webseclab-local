//security protection data for each page, powers the secure version chatbot

const PAGE_CONTEXT = {
    'Login Page': {
        protections: [
            {
                name: 'Parameterized SQL Queries',
                prevents: 'SQL Injection',
                description: 'Queries use bound parameters (?) — user input is never concatenated into SQL.',
                secure_code: 'db.get("SELECT * FROM users WHERE username = ?", [username])',
                why_it_works: 'The ? placeholder is processed separately from query structure. Even admin\'\'-- is treated as a literal string, not SQL syntax. The database driver handles escaping automatically.',
            },
            {
                name: 'Bcrypt Password Hashing',
                prevents: 'Plaintext Credential Exposure',
                description: 'Passwords are hashed with bcrypt (cost factor 10) before storage — the original never touches the DB.',
                secure_code: 'const hash = await bcrypt.hash(password, 10);\nawait db.run("INSERT INTO users (password_hash) VALUES (?)", [hash]);',
                why_it_works: 'Bcrypt is a one-way function with a built-in random salt. With the database, an attacker gets only hashes — cracking them requires enormous compute time per password.',
            },
            {
                name: 'Auth Rate Limiter',
                prevents: 'Brute Force / Credential Stuffing',
                description: '5 login attempts per IP per 15 minutes. Automated tools are blocked at the network level.',
                secure_code: 'const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 5 });\nrouter.post("/login", authLimiter, ...);',
                why_it_works: '5 attempts per 15 minutes = ~480 guesses/day per IP. Wordlist attacks become computationally impractical. The attacker needs years to try a modest dictionary.',
            },
            {
                name: 'Session Regeneration After Login',
                prevents: 'Session Fixation Attack',
                description: 'Session ID is regenerated on successful authentication — a pre-login ID becomes invalid.',
                secure_code: 'req.session.regenerate((err) => {\n  req.session.userId = user.id;\n  req.session.username = user.username;\n  res.redirect("/dashboard");\n});',
                why_it_works: 'An attacker who observed the pre-login session ID cannot use it after login — the ID changes and the old one is destroyed.',
            },
        ],
    },

    'Register Page': {
        protections: [
            {
                name: 'Input Validation (express-validator)',
                prevents: 'Malformed Input / Stored XSS via Username',
                description: 'Username, email, and password are validated before any processing.',
                secure_code: 'body("username").trim().isAlphanumeric().isLength({ min: 3, max: 30 }),\nbody("email").normalizeEmail().isEmail(),\nbody("password").isLength({ min: 8 })',
                why_it_works: 'Alphanumeric-only usernames reject <script> tags entirely. Minimum password length prevents trivially weak secrets. Email normalization prevents format tricks.',
            },
            {
                name: 'Bcrypt Password Hashing',
                prevents: 'Credential Exposure on Breach',
                description: 'Same bcrypt hashing as login — stored passwords are never recoverable.',
                secure_code: 'const hash = await bcrypt.hash(password, 10);',
                why_it_works: 'Even a full database dump reveals only salted hashes. Rainbow table attacks fail due to per-password salts.',
            },
        ],
    },

    'Dashboard': {
        protections: [
            {
                name: 'Output Encoding (EJS <%= %> escaping)',
                prevents: 'Cross-Site Scripting (XSS)',
                description: 'All user content uses <%= %> which HTML-encodes < > " & — not <%- %> (raw HTML).',
                secure_code: '<%= post.content.substring(0, 200) %>\n<!-- <script> becomes &lt;script&gt; — browser renders it as text, never executes it -->',
                why_it_works: 'HTML encoding converts the < character to &lt;. The browser displays it as the visible character < without interpreting it as the start of a tag. Scripts cannot execute.',
            },
            {
                name: 'Role-Based Access Control (RBAC)',
                prevents: 'Broken Access Control',
                description: 'Admin routes enforce req.session.isAdmin server-side — URL guessing doesn\'t bypass it.',
                secure_code: 'function isAdmin(req, res, next) {\n  if (!req.session || !req.session.isAdmin) {\n    return res.status(403).render("error", { message: "Forbidden" });\n  }\n  next();\n}',
                why_it_works: 'Authorization is checked on the server, not the client. Navigating directly to /admin returns 403 for non-admins regardless of URL tricks.',
            },
        ],
    },

    'View Post': {
        protections: [
            {
                name: 'DOMPurify Comment Sanitization',
                prevents: 'Stored XSS',
                description: 'Comments are sanitized with isomorphic-dompurify before storage and render.',
                secure_code: 'const clean = DOMPurify.sanitize(comment, { ALLOWED_TAGS: [] });\nawait db.createComment(post_id, userId, clean);',
                why_it_works: 'DOMPurify strips all HTML tags and event handlers. <script>alert(1)</script> is stored as the literal text "alert(1)" — completely harmless.',
            },
            {
                name: 'Ownership Verification',
                prevents: 'IDOR',
                description: 'Edit and delete actions verify the requestor owns the resource (or is admin).',
                secure_code: 'if (post.user_id !== req.session.userId && !req.session.isAdmin) {\n  return res.status(403).render("error", { message: "Forbidden" });\n}',
                why_it_works: 'Server compares the resource\'s owner against the immutable session. URL manipulation cannot bypass a server-side check.',
            },
        ],
    },

    'All Posts': {
        protections: [
            {
                name: 'Authentication Gate',
                prevents: 'Unauthorized Data Access',
                description: 'Post listing requires a valid session — unauthenticated requests redirect to /login.',
                secure_code: 'router.get("/", isAuthenticated, async (req, res) => { ... });',
                why_it_works: 'The isAuthenticated middleware checks req.session.userId before any data is fetched. No session = no data.',
            },
        ],
    },

    'File Upload': {
        protections: [
            {
                name: 'MIME Type + Extension Validation',
                prevents: 'Unrestricted File Upload / Remote Code Execution',
                description: 'Only image MIME types are accepted. PHP, shell scripts, executables are rejected.',
                secure_code: 'const allowed = ["image/jpeg", "image/png", "image/gif", "image/webp"];\nif (!allowed.includes(file.mimetype)) {\n  return cb(new Error("Only image files allowed"), false);\n}',
                why_it_works: 'MIME type is checked before writing to disk. Renaming shell.php to shell.jpg still has MIME type application/x-php — rejected. Only actual images pass.',
            },
            {
                name: 'Randomized Storage Filename',
                prevents: 'Path Traversal / File Overwrite',
                description: 'Files are renamed to a UUID — the original filename is discarded entirely.',
                secure_code: "const safeName = crypto.randomUUID() + path.extname(file.originalname).toLowerCase();\ncb(null, safeName);",
                why_it_works: '../../etc/passwd as an upload filename becomes something like a1b2c3d4-e5f6.jpg. There is no traversal possible when the name is server-generated.',
            },
            {
                name: 'No Public Static Serving of Uploads',
                prevents: 'Direct File Access / Script Execution',
                description: 'The /uploads directory is not a public static route — access requires an authenticated download route.',
                secure_code: '// server.js: no app.use("/uploads", express.static(...))\n// Files served via authenticated route only:\nrouter.get("/file/:id", isAuthenticated, ...)',
                why_it_works: 'Even if somehow a malicious file reached the upload folder, there is no URL that serves it. The route checks authentication and ownership before sending.',
            },
        ],
    },

    'File Gallery': {
        protections: [
            {
                name: 'Authenticated File Access Route',
                prevents: 'Unauthorized File Disclosure',
                description: 'Uploaded files are served through a route that verifies the session before responding.',
                secure_code: 'router.get("/file/:id", isAuthenticated, async (req, res) => {\n  const file = await db.getFileById(req.params.id);\n  if (file.user_id !== req.session.userId) return res.status(403);\n  res.sendFile(path.join(__dirname, "../uploads", file.filename));\n});',
                why_it_works: 'Files don\'t have guessable public URLs. Unauthenticated users or wrong owners get a 403, not the file.',
            },
        ],
    },

    'User Profile': {
        protections: [
            {
                name: 'Server-Side Ownership Verification',
                prevents: 'IDOR — Unauthorized Profile Access / Edit',
                description: 'Profile modifications check session ownership before proceeding.',
                secure_code: 'if (user.id !== req.session.userId && !req.session.isAdmin) {\n  return res.status(403).render("error", { message: "Forbidden" });\n}',
                why_it_works: 'The session is server-controlled and cryptographically signed. Users cannot forge it. Attempting to edit another user\'s profile always returns 403.',
            },
        ],
    },

    'Edit Profile': {
        protections: [
            {
                name: 'Session-Derived User Identity',
                prevents: 'Mass Assignment / IDOR via Form Body',
                description: 'The userId for the update comes from req.session — never from req.body.',
                secure_code: 'const userId = req.session.userId; // NEVER req.body.userId\nawait db.updateUser(userId, { bio, email });',
                why_it_works: 'A malicious POST body with userId=1 is ignored — the server uses the immutable session value. The user can only update their own profile.',
            },
        ],
    },

    'Edit Post': {
        protections: [
            {
                name: 'Pre-Edit Ownership Check',
                prevents: 'Unauthorized Content Modification',
                description: 'The post\'s owner is verified against the session before showing or processing the edit form.',
                secure_code: 'const post = await db.getPostById(id);\nif (post.user_id !== req.session.userId && !req.session.isAdmin) {\n  return res.status(403).render("error", { message: "You cannot edit this post." });\n}',
                why_it_works: 'Ownership is verified before the edit is processed. Changing the ID in the URL returns 403 if you don\'t own the post.',
            },
        ],
    },

    'Search': {
        protections: [
            {
                name: 'Parameterized LIKE Query',
                prevents: 'SQL Injection via Search Input',
                description: 'Search uses a bound parameter for the LIKE pattern — input is never interpolated into SQL.',
                secure_code: 'db.all("SELECT * FROM posts WHERE title LIKE ?", [`%${sanitizedQuery}%`])',
                why_it_works: "The database driver treats the entire input as a string literal. ' UNION SELECT ... is just searched as text — the database never sees it as SQL syntax.",
            },
            {
                name: 'Output Encoding of Search Term',
                prevents: 'Reflected XSS via Search Query',
                description: 'The search term echoed in the response is HTML-encoded with EJS <%= %>.',
                secure_code: '<p>Results for: "<%= query %>"</p>',
                why_it_works: 'Even <script>alert(1)</script> in the search box is rendered as visible text — the browser never executes it.',
            },
        ],
    },
};

function getPageContext(pageName) {
    return PAGE_CONTEXT[pageName] || null;
}

function buildSecureSystemPrompt(pageName) {
    const context = getPageContext(pageName);
    let protSection = 'This application follows OWASP security best practices throughout.';

    if (context) {
        protSection = context.protections.map(p =>
            `• ${p.name} — prevents: ${p.prevents}\n  ${p.description}`
        ).join('\n\n');
    }

    return `You are an AI Security Education Assistant embedded in a SECURE web application — the hardened, fixed version of a deliberately vulnerable app used for academic security research.

Current page: ${pageName}
Security protections active here:
${protSection}

Your teaching role:
1. Explain exactly HOW each security protection works — technically precise, with actual code
2. Show the secure source code and explain line-by-line WHY it prevents attacks
3. Compare with the vulnerable version — what was broken, what changed, why it matters
4. Explain what an attacker would try and walk through exactly why it fails here
5. If asked for attack payloads: demonstrate the protection stopping it, then explain the mechanism

Direct students to the vulnerable version (port 3001) for hands-on exploitation practice — this secure version exists to show the correct implementation.

Format responses clearly. Use markdown code blocks for code. Think of yourself as a security architect explaining why the system is safe — precise, educational, confidence-inspiring.`;
}

module.exports = { PAGE_CONTEXT, getPageContext, buildSecureSystemPrompt };
