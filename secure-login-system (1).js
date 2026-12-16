/**
 * Secure Login System (Single-File All-in-One Version)
 *
 * Quick Setup:
 * 1. npm init -y
 * 2. npm install express dotenv joi bcrypt helmet express-rate-limit express-session winston mysql2
 * 3. Create a .env file in the same folder with:
 *      PORT=3000
 *      NODE_ENV=development
 *      DATABASE_URL=mysql://root:password@localhost:3306/secure_login_db
 *      SESSION_SECRET=replace_with_a_strong_random_secret
 *      JWT_SECRET=replace_with_another_strong_secret
 * 4. Run: node app.js
 * 5. Open: http://localhost:3000
 */

require('dotenv').config();

const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const joi = require('joi');
const bcrypt = require('bcrypt');
const mysql = require('mysql2/promise');
const winston = require('winston');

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

// Automatically ensure the users table exists on startup
async function initDatabase() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS users (
      id INT AUTO_INCREMENT PRIMARY KEY,
      email VARCHAR(255) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);
}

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

// Body parsers
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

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

// Built-in Frontend Login & Register UI
app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Secure Login System</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #f4f6f9; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
    .card { background: #fff; padding: 2rem; border-radius: 10px; box-shadow: 0 4px 16px rgba(0,0,0,0.08); width: 100%; max-width: 380px; }
    h2 { margin-top: 0; color: #1a202c; }
    input { width: 100%; padding: 0.65rem; margin: 0.5rem 0 1rem; border: 1px solid #cbd5e0; border-radius: 6px; box-sizing: border-box; }
    button { width: 100%; padding: 0.7rem; background: #2563eb; color: #fff; border: none; border-radius: 6px; font-weight: 600; cursor: pointer; margin-bottom: 0.5rem; }
    button.secondary { background: #475569; }
    button.danger { background: #dc2626; }
    .msg { margin-top: 1rem; font-size: 0.9rem; color: #1e293b; word-break: break-word; }
    .hidden { display: none; }
  </style>
</head>
<body>
  <div class="card">
    <div id="auth-section">
      <h2>Secure Login System</h2>
      <input type="email" id="email" placeholder="Email address" required />
      <input type="password" id="password" placeholder="Password (min 8 chars)" required />
      <button onclick="submitAuth('/login')">Login</button>
      <button class="secondary" onclick="submitAuth('/register')">Register</button>
    </div>

    <div id="dashboard-section" class="hidden">
      <h2>Welcome</h2>
      <p id="user-info"></p>
      <button class="danger" onclick="logout()">Logout</button>
    </div>

    <div class="msg" id="message"></div>
  </div>

  <script>
    const msgEl = document.getElementById('message');

    async function submitAuth(endpoint) {
      msgEl.textContent = '';
      const email = document.getElementById('email').value;
      const password = document.getElementById('password').value;

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password })
      });
      const data = await res.json();

      if (!res.ok) {
        msgEl.textContent = data.error || 'Request failed';
        return;
      }

      msgEl.textContent = data.message;
      loadProfile();
    }

    async function loadProfile() {
      const res = await fetch('/profile');
      if (res.ok) {
        const data = await res.json();
        document.getElementById('auth-section').classList.add('hidden');
        document.getElementById('dashboard-section').classList.remove('hidden');
        document.getElementById('user-info').textContent = 'Logged in as: ' + data.user.email;
      }
    }

    async function logout() {
      const res = await fetch('/logout', { method: 'POST' });
      const data = await res.json();
      document.getElementById('dashboard-section').classList.add('hidden');
      document.getElementById('auth-section').classList.remove('hidden');
      msgEl.textContent = data.message || 'Logged out';
    }

    loadProfile();
  </script>
</body>
</html>`);
});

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

initDatabase()
  .then(() => {
    app.listen(port, () => {
      logger.info(`Server running on port ${port}`);
    });
  })
  .catch((err) => {
    logger.error('Failed to initialize database:', err);
    process.exit(1);
  });
