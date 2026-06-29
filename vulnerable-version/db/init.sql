-- database initialization script for vulnerable blog application
-- this schema is intentionally insecure for educational purposes

-- users table - vulnerable: no foreign key constraints!
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,  -- stores plaintext passwords!
    role TEXT DEFAULT 'user',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- posts table - vulnerable: no foreign key to users!
CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,  -- should be foreign key but isn't!
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- comments table - vulnerable: no foreign keys!
CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL,  -- should be foreign key
    user_id INTEGER NOT NULL,  -- should be foreign key
    comment TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- sessions table
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    user_id INTEGER,
    data TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME
);

-- files metadata table - vulnerable: no validation!
CREATE TABLE IF NOT EXISTS files_metadata (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    filename TEXT NOT NULL,
    original_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    mime_type TEXT NOT NULL,
    uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- insert default admin user with plaintext password (vulnerable)
INSERT OR IGNORE INTO users (id, username, email, password, role) 
VALUES (1, 'admin', 'admin@example.com', 'admin123', 'admin');

-- insert test user raul with plaintext password (vulnerable)
INSERT OR IGNORE INTO users (id, username, email, password, role) 
VALUES (2, 'raul', 'raul@example.com', 'password123', 'user');

-- insert test user luca
INSERT OR IGNORE INTO users (id, username, email, password, role) 
VALUES (3, 'luca', 'luca@example.com', 'qwerty', 'user');

-- insert sample posts
INSERT OR IGNORE INTO posts (id, user_id, title, content) 
VALUES (1, 1, 'Welcome to the Vulnerable Blog', 
'<p>This is a demonstration blog application that contains <strong>intentional security vulnerabilities</strong> for educational purposes.</p><p>Use this application to learn about common web application vulnerabilities and how to exploit them.</p>');

INSERT OR IGNORE INTO posts (id, user_id, title, content) 
VALUES (2, 2, 'The Future of AI in Software Development', 
'<p>Artificial intelligence is revolutionizing how we write code. Modern tools like GitHub Copilot and ChatGPT are changing the development workflow.</p><p>Key areas where AI is making an impact:</p><ul><li>Automated code generation and completion</li><li>Bug detection and security scanning</li><li>Code review and optimization suggestions</li><li>Documentation generation</li></ul><p>The future of programming will be a collaboration between human creativity and AI efficiency.</p>');

INSERT OR IGNORE INTO posts (id, user_id, title, content) 
VALUES (3, 3, 'Best Gaming Setups for 2026', 
'<p>Gaming has evolved massively and here are the top components for an ultimate gaming experience:</p><ul><li>RTX 5090 GPU for maximum fps</li><li>AMD Ryzen 9 9950X processor</li><li>240Hz OLED monitor with HDR</li><li>Mechanical keyboard with custom switches</li><li>High DPI gaming mouse</li></ul><p>With these specs you can run any game at ultra settings. What is your dream setup?</p>');

INSERT OR IGNORE INTO posts (id, user_id, title, content) 
VALUES (4, 2, 'Why JavaScript Still Dominates Web Development', 
'<p>JavaScript continues to be the most popular language for web development. Here is why:</p><p>Full-stack development with Node.js means one language for frontend and backend. The ecosystem is massive with npm hosting millions of packages. Frameworks like React, Vue, and Angular make building complex UIs easier than ever.</p><p>Despite newer languages emerging, JavaScript is not going anywhere.</p>');

INSERT OR IGNORE INTO posts (id, user_id, title, content) 
VALUES (5, 3, 'Top 5 Indie Games You Must Play', 
'<p>Indie games are pushing creative boundaries. Here are my favorites:</p><ol><li>Hollow Knight - amazing metroidvania with incredible art</li><li>Hades - roguelike perfection with great story</li><li>Celeste - challenging platformer with touching narrative</li><li>Stardew Valley - the ultimate farming sim</li><li>Undertale - unique combat and memorable characters</li></ol><p>These games prove you do not need AAA budgets to create masterpieces.</p>');

-- insert sample comments
INSERT OR IGNORE INTO comments (id, post_id, user_id, comment) 
VALUES (1, 1, 2, 'great introduction, looking forward to learning more about security');

INSERT OR IGNORE INTO comments (id, post_id, user_id, comment) 
VALUES (2, 2, 3, 'ai is definitely changing the game, excited to see where this goes');

INSERT OR IGNORE INTO comments (id, post_id, user_id, comment) 
VALUES (3, 3, 2, 'that gpu is insane, gonna save up for the rtx 5090');

INSERT OR IGNORE INTO comments (id, post_id, user_id, comment) 
VALUES (4, 4, 3, 'javascript everywhere haha, cant escape it');

INSERT OR IGNORE INTO comments (id, post_id, user_id, comment) 
VALUES (5, 5, 2, 'hollow knight is a masterpiece, the soundtrack alone is worth it');
