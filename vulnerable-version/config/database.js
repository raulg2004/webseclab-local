const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const DB_PATH = path.join(__dirname, '..', 'db', 'database.db');

const db = new sqlite3.Database(DB_PATH, (err) => {
    if (err) {
        console.error('Error opening database:', err.message);
    } else {
        console.log('Connected to SQLite database');
    }
});

function initialize() {
    db.serialize(() => {
        //no foreign key constraints so orphaned records accumulate silently
        db.run(`
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT DEFAULT 'user',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        `);

        //no foreign key to users, so posts survive after the author is deleted
        db.run(`
            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        `);

        //no referential integrity, so dangling comments are possible
        db.run(`
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                post_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                comment TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        `);

        db.run(`
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                user_id INTEGER,
                data TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                expires_at DATETIME
            )
        `);

        //no mime_type or size constraints, any file record can be stored
        db.run(`
            CREATE TABLE IF NOT EXISTS files_metadata (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                original_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                mime_type TEXT NOT NULL,
                uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        `);

        //seed users match credentials.txt exactly - admin must exist for the sql injection demo
        //passwords stored in plaintext (intentional vulnerability for the vulnerable version)
        db.run(`INSERT OR IGNORE INTO users (username, email, password, role)
                VALUES ('admin', 'admin@example.com', 'admin123', 'admin')`);
        db.run(`INSERT OR IGNORE INTO users (username, email, password, role)
                VALUES ('raul', 'raul@example.com', 'password123', 'user')`);
        db.run(`INSERT OR IGNORE INTO users (username, email, password, role)
                VALUES ('luca', 'luca@example.com', 'qwerty', 'user')`);
        db.run(
            `INSERT OR IGNORE INTO users (username, email, password, role)
             VALUES ('guest', 'guest@local', 'guest', 'user')`
        );

        //seed 3 starter posts so students have content to test against immediately
        //uses WHERE NOT EXISTS so re-runs are safe and never duplicate
        const seedPosts = [
            { title: 'Welcome to the Security Lab', content: 'This platform is a hands-on security education environment. Explore the vulnerable version to learn how attacks work, and the secure version to see how they are prevented. Use the AI Security Tutor for hints and explanations.' },
            { title: 'SQL Injection: How It Works', content: 'SQL injection is one of the most common web vulnerabilities. It occurs when user input is concatenated directly into SQL queries. Try username admin\'-- in the login form to bypass authentication. The secure version prevents this with parameterized queries.' },
            { title: 'Cross-Site Scripting (XSS)', content: 'XSS attacks inject malicious scripts into pages viewed by other users. Try posting a comment with <script>alert("XSS")</script> and see it execute when the page loads. The secure version sanitizes all input with DOMPurify before storing it.' },
        ];
        for (const p of seedPosts) {
            db.run(
                `INSERT INTO posts (user_id, title, content)
                 SELECT id, ?, ? FROM users WHERE username = 'admin'
                 AND NOT EXISTS (SELECT 1 FROM posts WHERE title = ?)`,
                [p.title, p.content, p.title]
            );
        }

        db.run('SELECT 1', [], () => console.log('database schema ready'));
    });
}

module.exports = {
    db,
    initialize
};
