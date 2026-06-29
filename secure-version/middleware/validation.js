const { body, param, query, validationResult } = require('express-validator');

//input validation rules built with express-validator

//handle validation errors
function handleValidationErrors(req, res, next) {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).render('error', {
            message: 'Validation failed: ' + errors.array().map(e => e.msg).join(', '),
            error: { status: 400 },
            csrfToken: req.csrfToken ? req.csrfToken() : null
        });
    }
    next();
}

//validation rules for different routes
const validationRules = {
    //user registration validation
    register: [
        body('username')
            .trim()
            .isLength({ min: 3, max: 30 })
            .withMessage('Username must be between 3 and 30 characters')
            .matches(/^[a-zA-Z0-9_-]+$/)
            .withMessage('Username can only contain letters, numbers, underscores and hyphens'),
        body('email')
            .trim()
            .isEmail()
            .withMessage('Must be a valid email address')
            .normalizeEmail(),
        body('password')
            .isLength({ min: 8 })
            .withMessage('Password must be at least 8 characters long')
            .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)/)
            .withMessage('Password must contain at least one uppercase letter, one lowercase letter, and one number'),
    ],

    //login validation
    login: [
        body('username').trim().notEmpty().withMessage('Username is required'),
        body('password').notEmpty().withMessage('Password is required'),
    ],

    //post creation/edit validation
    post: [
        body('title')
            .trim()
            .isLength({ min: 1, max: 200 })
            .withMessage('Title must be between 1 and 200 characters'),
        body('content')
            .trim()
            .isLength({ min: 1, max: 10000 })
            .withMessage('Content must be between 1 and 10000 characters'),
    ],

    //comment validation
    comment: [
        body('comment')
            .trim()
            .isLength({ min: 1, max: 1000 })
            .withMessage('Comment must be between 1 and 1000 characters'),
        body('post_id')
            .isInt({ min: 1 })
            .withMessage('Invalid post ID'),
    ],

    //search validation
    search: [
        query('keyword')
            .optional()
            .trim()
            .isLength({ max: 100 })
            .withMessage('Search keyword too long'),
    ],

    //id parameter validation
    idParam: [
        param('id')
            .isInt({ min: 1 })
            .withMessage('Invalid ID parameter'),
    ],
};

module.exports = {
    handleValidationErrors,
    ...validationRules
};
