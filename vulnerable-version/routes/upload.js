const express = require('express');
const router = express.Router();
const multer = require('multer');
const path = require('path');
const db = require('../db/queries');
const { isAuthenticated } = require('../middleware/auth');
const { recordExploit } = require('../../cvss-dashboard/routes/exploit-detect');

//extensions that could be executed by a web server if uploaded
const DANGEROUS_EXTS = new Set(['.php', '.phtml', '.asp', '.aspx', '.jsp', '.exe', '.sh', '.bat', '.py', '.rb', '.pl', '.cgi']);

//original filename is kept as-is, so path traversal via "../" in the name is possible
const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, 'uploads/');
    },
    filename: function (req, file, cb) {
        cb(null, file.originalname);
    }
});

//no size limit and no mime-type filter, so any file type is accepted
const upload = multer({ storage: storage });

router.get('/', isAuthenticated, (req, res) => {
    res.render('upload', { error: null, success: null });
});

router.get('/gallery', isAuthenticated, async (req, res) => {
    try {
        const files = await db.getAllUploadedFiles();
        res.render('gallery', { files });
    } catch (error) {
        res.status(500).send(`Error: ${error.message}`);
    }
});

//unrestricted file upload - executable files land in a web-accessible directory
router.post('/', isAuthenticated, upload.single('file'), async (req, res) => {
    try {
        if (!req.file) {
            return res.render('upload', { error: 'No file selected', success: null });
        }

        const userId = req.session.userId;
        const filename = req.file.filename;

        //records the exploit if the uploaded file has an executable extension
        const ext = path.extname(filename).toLowerCase();
        if (DANGEROUS_EXTS.has(ext)) {
            recordExploit(req, 'unrestricted_file_upload', 'File Upload', {
                payload: filename,
                note: `Uploaded executable file: ${filename} — accessible at /uploads/${filename}`,
            });
        }
        const originalName = req.file.originalname;
        const filePath = req.file.path;
        const fileSize = req.file.size;
        const mimeType = req.file.mimetype;

        await db.saveFileMetadata(userId, filename, originalName, filePath, fileSize, mimeType);

        res.render('upload', {
            error: null,
            success: `File uploaded successfully: ${originalName}`
        });
    } catch (error) {
        res.render('upload', { error: error.message, success: null });
    }
});

module.exports = router;
