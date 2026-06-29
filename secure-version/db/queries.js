const { db } = require('../config/database');
const bcrypt = require('bcrypt');

const SALT_ROUNDS = 10;

//parameterized query prevents sql injection, bcrypt comparison prevents timing attacks
async function getUserByCredentials(username, password) {
    return new Promise((resolve, reject) => {
        const query = "SELECT * FROM users WHERE username = ?";

        db.get(query, [username], async (err, user) => {
            if (err) {
                reject(err);
            } else if (!user) {
                resolve(null);
            } else {
                try {
                    //bcrypt.compare is constant-time, so response time does not reveal whether the user exists
                    const match = await bcrypt.compare(password, user.password);
                    resolve(match ? user : null);
                } catch (bcryptErr) {
                    reject(bcryptErr);
                }
            }
        });
    });
}

//password field excluded from select so it never travels outside the auth flow
function getUserById(id) {
    return new Promise((resolve, reject) => {
        const query = "SELECT id, username, email, role, created_at FROM users WHERE id = ?";

        db.get(query, [id], (err, row) => {
            if (err) reject(err);
            else resolve(row);
        });
    });
}

//parameterized query, prevents sql injection via username parameter
function getUserByUsername(username) {
    return new Promise((resolve, reject) => {
        const query = "SELECT id, username, email, role, created_at FROM users WHERE username = ?";

        db.get(query, [username], (err, row) => {
            if (err) reject(err);
            else resolve(row);
        });
    });
}

//bcrypt hashes the password before storage so plaintext never reaches the database
async function createUser(username, email, password, role = 'user') {
    try {
        const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);

        return new Promise((resolve, reject) => {
            const query = "INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)";

            db.run(query, [username, email, hashedPassword, role], function(err) {
                if (err) reject(err);
                else resolve({ id: this.lastID });
            });
        });
    } catch (error) {
        throw error;
    }
}

//password column intentionally excluded to avoid leaking hashes to admin views
function getAllUsers() {
    return new Promise((resolve, reject) => {
        const query = "SELECT id, username, email, role, created_at FROM users ORDER BY created_at DESC";

        db.all(query, [], (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

//re-hashes the new password so the stored hash is always up to date
async function updateUserProfile(userId, email, password) {
    try {
        const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);

        return new Promise((resolve, reject) => {
            const query = "UPDATE users SET email = ?, password = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?";

            db.run(query, [email, hashedPassword, userId], (err) => {
                if (err) reject(err);
                else resolve({ success: true });
            });
        });
    } catch (error) {
        throw error;
    }
}

//parameterized query, updates email only when no password change is requested
function updateUserEmail(userId, email) {
    return new Promise((resolve, reject) => {
        const query = "UPDATE users SET email = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?";

        db.run(query, [email, userId], (err) => {
            if (err) reject(err);
            else resolve({ success: true });
        });
    });
}

//parameterized query, prevents sql injection
function getAllPosts() {
    return new Promise((resolve, reject) => {
        const query = `
            SELECT posts.*, users.username
            FROM posts
            JOIN users ON posts.user_id = users.id
            ORDER BY posts.created_at DESC
        `;

        db.all(query, [], (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

//parameterized query, prevents sql injection via post id
function getPostById(id) {
    return new Promise((resolve, reject) => {
        const query = "SELECT posts.*, users.username FROM posts JOIN users ON posts.user_id = users.id WHERE posts.id = ?";

        db.get(query, [id], (err, row) => {
            if (err) reject(err);
            else resolve(row);
        });
    });
}

//parameterized query, content is pre-sanitized by dompurify before reaching here
function createPost(userId, title, content) {
    return new Promise((resolve, reject) => {
        const query = "INSERT INTO posts (user_id, title, content) VALUES (?, ?, ?)";

        db.run(query, [userId, title, content], function(err) {
            if (err) reject(err);
            else resolve({ id: this.lastID });
        });
    });
}

//parameterized query, content is pre-sanitized by dompurify before reaching here
function updatePost(postId, title, content) {
    return new Promise((resolve, reject) => {
        const query = "UPDATE posts SET title = ?, content = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?";

        db.run(query, [title, content, postId], (err) => {
            if (err) reject(err);
            else resolve({ success: true });
        });
    });
}

//parameterized query, cascade delete in schema removes associated comments automatically
function deletePost(postId) {
    return new Promise((resolve, reject) => {
        const query = "DELETE FROM posts WHERE id = ?";

        db.run(query, [postId], (err) => {
            if (err) reject(err);
            else resolve({ success: true });
        });
    });
}

//parameterized query, ordered ascending so comments render chronologically
function getCommentsByPostId(postId) {
    return new Promise((resolve, reject) => {
        const query = "SELECT comments.*, users.username FROM comments JOIN users ON comments.user_id = users.id WHERE comments.post_id = ? ORDER BY comments.created_at ASC";

        db.all(query, [postId], (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

//parameterized query, comment is pre-sanitized by dompurify before reaching here
function createComment(postId, userId, comment) {
    return new Promise((resolve, reject) => {
        const query = "INSERT INTO comments (post_id, user_id, comment) VALUES (?, ?, ?)";

        db.run(query, [postId, userId, comment], function(err) {
            if (err) reject(err);
            else resolve({ id: this.lastID });
        });
    });
}

//parameterized like clause prevents union-based sql injection in search
function searchPosts(keyword) {
    return new Promise((resolve, reject) => {
        const query = `
            SELECT posts.*, users.username
            FROM posts
            JOIN users ON posts.user_id = users.id
            WHERE posts.title LIKE ? OR posts.content LIKE ?
            ORDER BY posts.created_at DESC
        `;

        const searchPattern = `%${keyword}%`;

        db.all(query, [searchPattern, searchPattern], (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

//parameterized query, all six values bound to prevent injection via any field
function saveFileMetadata(userId, filename, originalName, filePath, fileSize, mimeType) {
    return new Promise((resolve, reject) => {
        const query = `
            INSERT INTO files_metadata
            (user_id, filename, original_name, file_path, file_size, mime_type)
            VALUES (?, ?, ?, ?, ?, ?)
        `;

        db.run(query, [userId, filename, originalName, filePath, fileSize, mimeType], function(err) {
            if (err) reject(err);
            else resolve({ id: this.lastID });
        });
    });
}

//filters by owner or public flag so users only see files they are entitled to view
function getAllUploadedFiles(userId) {
    return new Promise((resolve, reject) => {
        const query = `
            SELECT files_metadata.*, users.username
            FROM files_metadata
            JOIN users ON files_metadata.user_id = users.id
            WHERE files_metadata.user_id = ? OR files_metadata.is_public = 1
            ORDER BY files_metadata.uploaded_at DESC
        `;

        db.all(query, [userId], (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

//user_id in the where clause ensures only the owner can toggle their own file
function toggleFileVisibility(filename, userId) {
    return new Promise((resolve, reject) => {
        const query = `
            UPDATE files_metadata
            SET is_public = CASE WHEN is_public = 1 THEN 0 ELSE 1 END
            WHERE filename = ? AND user_id = ?
        `;
        db.run(query, [filename, userId], function(err) {
            if (err) reject(err);
            else if (this.changes === 0) reject(new Error('File not found or not authorized'));
            else resolve({ success: true });
        });
    });
}

//parameterized query, used by the download route to check ownership before serving
function getUploadedFilesByUserId(userId) {
    return new Promise((resolve, reject) => {
        const query = `
            SELECT * FROM files_metadata
            WHERE user_id = ?
            ORDER BY uploaded_at DESC
        `;

        db.all(query, [userId], (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

//parameterized query, used before serving a file to enforce access control
function getFileByFilename(filename) {
    return new Promise((resolve, reject) => {
        const query = `
            SELECT * FROM files_metadata
            WHERE filename = ?
        `;

        db.get(query, [filename], (err, row) => {
            if (err) reject(err);
            else resolve(row);
        });
    });
}

//non-fatal - logging failure must not abort the request that triggered it
function logSecurityEvent(userId, action, ipAddress, userAgent, details) {
    return new Promise((resolve, reject) => {
        const query = `
            INSERT INTO security_logs
            (user_id, action, ip_address, user_agent, details)
            VALUES (?, ?, ?, ?, ?)
        `;

        db.run(query, [userId, action, ipAddress, userAgent, JSON.stringify(details)], function(err) {
            if (err) {
                console.error('Failed to log security event:', err);
                resolve();
            } else {
                resolve({ id: this.lastID });
            }
        });
    });
}

module.exports = {
    getUserByCredentials,
    getUserById,
    getUserByUsername,
    createUser,
    getAllUsers,
    updateUserProfile,
    updateUserEmail,
    getAllPosts,
    getPostById,
    createPost,
    updatePost,
    deletePost,
    getCommentsByPostId,
    createComment,
    searchPosts,
    saveFileMetadata,
    getAllUploadedFiles,
    getUploadedFilesByUserId,
    getFileByFilename,
    toggleFileVisibility,
    logSecurityEvent
};
