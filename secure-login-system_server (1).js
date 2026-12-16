require('dotenv').config();

const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const joi = require('joi');
const bcrypt = require('bcrypt');
const mysql = require('mysql2/promise');
const winston = require('winston');
const path = require('path');

const app = express();

// Environment variables
const dbUrl = process.env.DATABASE_URL;
const jwtSecret = process.env.JWT_SECRET;
const sessionSecret = process.env.SESSION_SECRET || 'change_this_session_secret';
const port = process.env.PORT || 3000;

// Winston logger setup
const logger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json()
  ),
  transports: [
    new winston.transports.Console(),
    new winston.transports.File({ filename: 'error.log', level: 'error' })
  ]
});

// Database connection pool (supports parameterized queries)
const db = mysql.createPool(dbUrl);

// Security headers with Helmet (always use HTTPS in production)
app.use(
  helmet({
    contentSecurityPolicy: false,
    hsts: { maxAge: 31536000 },
    noSniff: true,
    xssFilter: true
  })
);

// Rate limiting & DDoS protection
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
  message: { error: 'Too many requests from this IP' }
});
app.use(limiter);

// Body parsers & static frontend files
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// Session management
app.use(
  session({
    secret: sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 60 * 60 * 1000 // 1 hour
    }
  })
);

// Joi validation schema
const userSchema = joi.object({
  email: joi.string().email().required(),
  password: joi.string().min(8).required()
});

// Auth middleware for protected routes
function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Unauthorized. Please log in.' });
  }
  next();
}

// Register endpoint
app.post('/register', async (req, res, next) => {
  try {
    const { error, value } = userSchema.validate(req.body);
    if (error) {
      return res.status(400).json({ error: error.details[0].message });
    }

    const { email, password } = value;

    // Check if user already exists using parameterized query
    const [existing] = await db.query(
      'SELECT id FROM users WHERE email = ?',
      [email]
    );
    if (existing.length > 0) {
      return res.status(409).json({ error: 'Email already registered' });
    }

    // Hash password before storing
    const saltRounds = 12;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    // Insert new user using parameterized query
    const [result] = await db.query(
      'INSERT INTO users (email, password_hash) VALUES (?, ?)',
      [email, hashedPassword]
    );

    req.session.userId = result.insertId;
    req.session.email = email;

    return res.status(201).json({
      message: 'User registered successfully',
      user: { id: result.insertId, email }
    });
  } catch (err) {
    next(err);
  }
});

// Login endpoint
app.post('/login', async (req, res, next) => {
  try {
    const { error, value } = userSchema.validate(req.body);
    if (error) {
      return res.status(400).json({ error: error.details[0].message });
    }

    const { email, password } = value;

    // Parameterized query to prevent SQL injection
    const [rows] = await db.query(
      'SELECT id, email, password_hash FROM users WHERE email = ?',
      [email]
    );

    if (rows.length === 0) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const user = rows[0];
    const isValid = await bcrypt.compare(password, user.password_hash);

    if (!isValid) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    // Regenerate session on login to prevent session fixation
    req.session.regenerate((regErr) => {
      if (regErr) return next(regErr);

      req.session.userId = user.id;
      req.session.email = user.email;

      return res.json({
        message: 'Login successful',
        user: { id: user.id, email: user.email }
      });
    });
  } catch (err) {
    next(err);
  }
});

// Protected profile route
app.get('/profile', requireAuth, async (req, res, next) => {
  try {
    const userId = req.session.userId;
    const query = 'SELECT id, email, created_at FROM users WHERE id = ?';
    const [rows] = await db.query(query, [userId]);

    if (rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }

    return res.json({ user: rows[0] });
  } catch (err) {
    next(err);
  }
});

// Logout endpoint
app.post('/logout', requireAuth, (req, res, next) => {
  req.session.destroy((err) => {
    if (err) {
      return next(err);
    }
    res.clearCookie('connect.sid');
    return res.json({ message: 'Logged out successfully' });
  });
});

// Global error handler
app.use((err, req, res, next) => {
  logger.error(err.stack);

  // Don't leak stack traces in production
  const message =
    process.env.NODE_ENV === 'production'
      ? 'Internal Server Error'
      : err.message;

  res.status(500).json({ error: message });
});

app.listen(port, () => {
  logger.info(`Server running on port ${port}`);
});
