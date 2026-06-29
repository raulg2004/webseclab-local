const { db } = require('../config/database');

//string concatenation throughout - every query here is vulnerable to sql injection

function getUserByCredentials(username, password) {
    return new Promise((resolve, reject) => {
        //attacker can supply username = "admin' --" to bypass password check entirely
        const query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'";

        db.get(query, (err, row) => {
            if (err) reject(err);
            else resolve(row);
        });
    });
}

//unsanitized id lets an attacker dump arbitrary rows via union-based injection
function getUserById(id) {
    return new Promise((resolve, reject) => {
        const query = "SELECT * FROM users WHERE id = " + id;

        db.get(query, (err, row) => {
            if (err) reject(err);
            else resolve(row);
        });
    });
}

function getUserByUsername(username) {
    return new Promise((resolve, reject) => {
        const query = "SELECT * FROM users WHERE username = '" + username + "'";

        db.get(query, (err, row) => {
            if (err) reject(err);
            else resolve(row);
        });
    });
}

//password stored as plaintext, so any database read exposes all credentials
function createUser(username, email, password) {
    return new Promise((resolve, reject) => {
        const query = "INSERT INTO users (username, email, password) VALUES ('" +
                      username + "', '" + email + "', '" + password + "')";

        db.run(query, function(err) {
            if (err) reject(err);
            else resolve({ id: this.lastID });
        });
    });
}

function getAllUsers() {
    return new Promise((resolve, reject) => {
        const query = "SELECT id, username, email, role, created_at FROM users";

        db.all(query, (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

function getAllPosts() {
    return new Promise((resolve, reject) => {
        const query = `
            SELECT posts.*, users.username
            FROM posts
            JOIN users ON posts.user_id = users.id
            ORDER BY posts.created_at DESC
        `;

        db.all(query, (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

//unsanitized id parameter enables sql injection via the url
function getPostById(id) {
    return new Promise((resolve, reject) => {
        const query = "SELECT posts.*, users.username FROM posts JOIN users ON posts.user_id = users.id WHERE posts.id = " + id;

        db.get(query, (err, row) => {
            if (err) reject(err);
            else resolve(row);
        });
    });
}

//parameterized to avoid write errors but content is stored raw, enabling stored xss
function createPost(userId, title, content) {
    return new Promise((resolve, reject) => {
        const query = "INSERT INTO posts (user_id, title, content) VALUES (?, ?, ?)";

        db.run(query, [userId, title, content], function(err) {
            if (err) reject(err);
            else resolve({ id: this.lastID });
        });
    });
}

//parameterized for writes but no html sanitization, so xss payloads survive updates
function updatePost(postId, title, content) {
    return new Promise((resolve, reject) => {
        const query = "UPDATE posts SET title = ?, content = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?";

        db.run(query, [title, content, postId], (err) => {
            if (err) reject(err);
            else resolve({ success: true });
        });
    });
}

//unsanitized postId allows sql injection in delete operations
function deletePost(postId) {
    return new Promise((resolve, reject) => {
        const query = "DELETE FROM posts WHERE id = " + postId;

        db.run(query, (err) => {
            if (err) reject(err);
            else resolve({ success: true });
        });
    });
}

//concatenated post_id lets an attacker read comments for any post via injection
function getCommentsByPostId(postId) {
    return new Promise((resolve, reject) => {
        const query = "SELECT comments.*, users.username FROM comments JOIN users ON comments.user_id = users.id WHERE comments.post_id = " + postId;

        db.all(query, (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

//stored xss - comment html is never escaped before being saved
function createComment(postId, userId, comment) {
    return new Promise((resolve, reject) => {
        const query = "INSERT INTO comments (post_id, user_id, comment) VALUES (?, ?, ?)";

        db.run(query, [postId, userId, comment], function(err) {
            if (err) reject(err);
            else resolve({ id: this.lastID });
        });
    });
}

//keyword injected directly into like clause, enabling union-based sql injection
function searchPosts(keyword) {
    return new Promise((resolve, reject) => {
        const query = "SELECT posts.*, users.username FROM posts JOIN users ON posts.user_id = users.id WHERE posts.title LIKE '%" +
                      keyword + "%' OR posts.content LIKE '%" + keyword + "%'";

        db.all(query, (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

function saveFileMetadata(userId, filename, originalName, filePath, fileSize, mimeType) {
    return new Promise((resolve, reject) => {
        const query = "INSERT INTO files_metadata (user_id, filename, original_name, file_path, file_size, mime_type) VALUES (?, ?, ?, ?, ?, ?)";

        db.run(query, [userId, filename, originalName, filePath, fileSize, mimeType], function(err) {
            if (err) reject(err);
            else resolve({ id: this.lastID });
        });
    });
}

function getAllUploadedFiles() {
    return new Promise((resolve, reject) => {
        const query = "SELECT files_metadata.*, users.username FROM files_metadata JOIN users ON files_metadata.user_id = users.id ORDER BY files_metadata.uploaded_at DESC";

        db.all(query, (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

//userId concatenated directly, allowing injection to read other users' files
function getUploadedFilesByUserId(userId) {
    return new Promise((resolve, reject) => {
        const query = "SELECT * FROM files_metadata WHERE user_id = " + userId + " ORDER BY uploaded_at DESC";

        db.all(query, (err, rows) => {
            if (err) reject(err);
            else resolve(rows);
        });
    });
}

//sql injection in update and password stored in plaintext
function updateUserProfile(userId, email, password) {
    return new Promise((resolve, reject) => {
        const query = "UPDATE users SET email = '" + email + "', password = '" + password +
                      "' WHERE id = " + userId;

        db.run(query, (err) => {
            if (err) reject(err);
            else resolve({ success: true });
        });
    });
}

//email update also uses string concatenation, enabling injection via email field
function updateUserEmail(userId, email) {
    return new Promise((resolve, reject) => {
        const query = "UPDATE users SET email = '" + email + "' WHERE id = " + userId;

        db.run(query, (err) => {
            if (err) reject(err);
            else resolve({ success: true });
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
    getUploadedFilesByUserId
};
