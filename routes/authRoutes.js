const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { body, validationResult } = require('express-validator');
const User = require('../models/user');

const router = express.Router();

// Replace with your actual User model path

// Utility: create JWT
function createToken(user) {
    return jwt.sign(
        { id: user._id, email: user.email },
        process.env.JWT_SECRET || 'CHANGE_THIS_SECRET',
        { expiresIn: '1h' }
    );
}

// Middleware: protect routes
async function authMiddleware(req, res, next) {
    const authHeader = req.get('Authorization') || req.get('authorization');
    if (!authHeader || !authHeader.startsWith('Bearer '))
        return res.status(401).json({ message: 'No token provided' });

    const token = authHeader.split(' ')[1];
    try {
        const payload = jwt.verify(token, process.env.JWT_SECRET || 'CHANGE_THIS_SECRET');
        req.user = { id: payload.id, email: payload.email };
        next();
    } catch (err) {
        return res.status(401).json({ message: 'Invalid or expired token' });
    }
}

/**
 * POST /api/auth/register
 * body: { name, email, password }
 */
router.post(
    '/register',
    [
        body('name').trim().notEmpty().withMessage('Name is required'),
        body('email').isEmail().withMessage('Valid email required').normalizeEmail(),
        body('password').isLength({ min: 6 }).withMessage('Password min 6 chars'),
    ],
    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

        const { name, email, password } = req.body;
        try {
            const existing = await User.findOne({ email });
            if (existing) return res.status(409).json({ message: 'Email already in use' });

            const salt = await bcrypt.genSalt(10);
            const hashed = await bcrypt.hash(password, salt);

            const user = new User({ name, email, password: hashed });
            await user.save();

            const token = createToken(user);
            res.status(201).json({ token, user: { id: user._id, name: user.name, email: user.email } });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
);

/**
 * POST /api/auth/login
 * body: { email, password }
 */
router.post(
    '/login',
    [
        body('email').isEmail().withMessage('Valid email required').normalizeEmail(),
        body('password').notEmpty().withMessage('Password required'),
    ],
    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

        const { email, password } = req.body;
        try {
            const user = await User.findOne({ email });
            if (!user) return res.status(401).json({ message: 'Invalid credentials' });

            const isMatch = await bcrypt.compare(password, user.password);
            if (!isMatch) return res.status(401).json({ message: 'Invalid credentials' });

            const token = createToken(user);
            res.json({ token, user: { id: user._id, name: user.name, email: user.email } });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
);

/**
 * GET /api/auth/me
 * headers: Authorization: Bearer <token>
 */
router.get('/me', authMiddleware, async (req, res) => {
    try {
        const user = await User.findById(req.user.id).select('-password');
        if (!user) return res.status(404).json({ message: 'User not found' });
        res.json({ user });
    } catch (err) {
        console.error(err);
        res.status(500).json({ message: 'Server error' });
    }
});

/**
 * POST /api/auth/logout
 * For stateless JWT, logout is handled client-side by removing token.
 * This endpoint is provided if you want to support token blacklisting later.
 */
router.post('/logout', (req, res) => {
    // If you use cookies, clear cookie here.
    res.json({ message: 'Logged out' });
});

module.exports = router;