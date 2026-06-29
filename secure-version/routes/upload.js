const express = require('express');
const router = express.Router();
const multer = require('multer');
const path = require('path');
const crypto = require('crypto');
const csrf = require('csurf');
const db = require('../db/queries');
const { isAuthenticated, isNotGuest } = require('../middleware/auth');

//csrf applied to GET routes here; POST upload skips global csrf because multipart parsing must happen first
const csrfProtection = csrf({ cookie: false });

const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, 'uploads/');
    },
    filename: function (req, file, cb) {
        //random hex name prevents path traversal and filename collision attacks
        const randomName = crypto.randomBytes(16).toString('hex');
        const ext = path.extname(file.originalname);
        cb(null, randomName + ext);
    }
});

//mime type checked here so multer rejects the file before it reaches the handler
function fileFilter(req, file, cb) {
    const allowedMimes = ['image/jpeg', 'image/png', 'image/gif', 'application/pdf'];

    if (allowedMimes.includes(file.mimetype)) {
        cb(null, true);
    } else {
        cb(new Error('Invalid file type. Only JPEG, PNG, GIF and PDF files are allowed.'), false);
    }
}

//5 mb limit and mime filter together prevent large-payload and executable-upload attacks
const upload = multer({
    storage: storage,
    limits: {
        fileSize: 5 * 1024 * 1024
    },
    fileFilter: fileFilter
});

router.get('/', isAuthenticated, isNotGuest, csrfProtection, (req, res) => {
    res.render('upload', {
        error: null,
        success: null,
        csrfToken: req.csrfToken()
    });
});

router.get('/gallery', isAuthenticated, csrfProtection, async (req, res) => {
    try {
        const files = await db.getAllUploadedFiles(req.session.userId);
        res.render('gallery', {
            files,
            currentUserId: req.session.userId,
            csrfToken: req.csrfToken()
        });
    } catch (error) {
        console.error('Gallery error:', error);
        res.status(500).render('error', {
            message: 'Error loading gallery',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

//user_id in the db query enforces that only the owner can toggle their own file
router.post('/toggle-visibility/:filename', isAuthenticated, csrfProtection, async (req, res) => {
    try {
        const filename = req.params.filename;
        await db.toggleFileVisibility(filename, req.session.userId);
        db.logSecurityEvent(req.session.userId, 'file_visibility_toggled', req.ip, req.get('user-agent'), { filename });
        res.redirect('/upload/gallery');
    } catch (error) {
        console.error('Toggle visibility error:', error);
        res.redirect('/upload/gallery');
    }
});

//upload POST skips global csrf middleware so multer can parse the multipart body before token validation
router.post('/', isAuthenticated, isNotGuest, (req, res) => {
    upload.single('file')(req, res, async function(err) {
        //fallback csrf token generator used because the global middleware was skipped for this route
        const getCsrfToken = () => {
            try {
                if (!req.session.csrfSecret) {
                    req.session.csrfSecret = crypto.randomBytes(24).toString('hex');
                }
                return req.session.csrfSecret;
            } catch (e) {
                return crypto.randomBytes(16).toString('hex');
            }
        };

        if (err instanceof multer.MulterError) {
            //multer error covers file-too-large and similar rejections
            return res.render('upload', {
                error: `Upload error: ${err.message}`,
                success: null,
                csrfToken: getCsrfToken()
            });
        } else if (err) {
            //non-multer error covers the fileFilter rejection for disallowed mime types
            return res.render('upload', {
                error: err.message,
                success: null,
                csrfToken: getCsrfToken()
            });
        }

        if (!req.file) {
            return res.render('upload', {
                error: 'No file selected',
                success: null,
                csrfToken: getCsrfToken()
            });
        }

        try {
            //second mime check after multer in case the filter was bypassed somehow
            const allowedMimes = ['image/jpeg', 'image/png', 'image/gif', 'application/pdf'];
            if (!allowedMimes.includes(req.file.mimetype)) {
                return res.render('upload', {
                    error: 'Invalid file type',
                    success: null,
                    csrfToken: getCsrfToken()
                });
            }

            const userId = req.session.userId;
            const filename = req.file.filename;
            const originalName = req.file.originalname;
            const filePath = req.file.path;
            const fileSize = req.file.size;
            const mimeType = req.file.mimetype;

            await db.saveFileMetadata(userId, filename, originalName, filePath, fileSize, mimeType);

            db.logSecurityEvent(userId, 'file_uploaded', req.ip, req.get('user-agent'), {
                filename: originalName,
                size: fileSize
            });

            res.render('upload', {
                error: null,
                success: `File uploaded successfully: ${originalName}`,
                csrfToken: getCsrfToken()
            });
        } catch (error) {
            console.error('File upload error:', error);
            res.render('upload', {
                error: 'Failed to save file metadata',
                success: null,
                csrfToken: getCsrfToken()
            });
        }
    });
});

//ownership or public flag checked before serving, so files are not directly enumerable
router.get('/file/:filename', isAuthenticated, async (req, res) => {
    try {
        const filename = req.params.filename;
        const filePath = path.join(__dirname, '..', 'uploads', filename);

        const fileRecord = await db.getFileByFilename(filename);

        if (!fileRecord) {
            return res.status(404).render('error', {
                message: 'File not found',
                error: { status: 404 },
                csrfToken: req.csrfToken()
            });
        }

        //access granted only if the requester owns the file or it has been made public
        const isOwner = fileRecord.user_id === req.session.userId;
        const isPublic = fileRecord.is_public === 1;

        if (!isOwner && !isPublic) {
            console.warn(`Unauthorized file access attempt: user ${req.session.userId} tried to access file ${filename} owned by user ${fileRecord.user_id}`);
            db.logSecurityEvent(req.session.userId, 'unauthorized_file_access', req.ip, req.get('user-agent'), { filename });

            return res.status(403).render('error', {
                message: 'Access denied - this file is private',
                error: { status: 403 },
                csrfToken: req.csrfToken()
            });
        }

        //res.download sets content-disposition attachment, so the browser downloads rather than executes
        res.download(filePath, fileRecord.original_name, (err) => {
            if (err) {
                console.error('File download error:', err);
                res.status(404).render('error', {
                    message: 'File not found',
                    error: { status: 404 },
                    csrfToken: req.csrfToken()
                });
            } else {
                db.logSecurityEvent(req.session.userId, 'file_downloaded', req.ip, req.get('user-agent'), { filename: fileRecord.original_name });
            }
        });
    } catch (error) {
        console.error('File access error:', error);
        res.status(500).render('error', {
            message: 'Error accessing file',
            error: { status: 500 },
            csrfToken: req.csrfToken()
        });
    }
});

module.exports = router;
