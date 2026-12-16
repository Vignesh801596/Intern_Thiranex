# Secure Login System

A Node.js & Express secure authentication web application featuring:
- **Password Hashing** with `bcrypt` (`saltRounds = 12`)
- **Input Validation** with `Joi`
- **SQL Injection Prevention** using parameterized queries (`mysql2`)
- **Session Management & Logout** with `express-session` (`httpOnly` cookies & session regeneration)
- **Security Headers & Rate Limiting** using `helmet` and `express-rate-limit`
- **Environment Configuration & Logging** with `dotenv` and `winston`

## Setup Instructions

1. **Install dependencies:**
   ```bash
   npm install
   npm audit
   ```

2. **Configure environment variables:**
   Copy `.env.example` to `.env` and update your MySQL credentials and secrets:
   ```bash
   cp .env.example .env
   ```

3. **Create the database table:**
   Run the SQL commands in `schema.sql` on your MySQL server.

4. **Start the server:**
   ```bash
   npm start
   ```
   Open `http://localhost:3000` in your browser.
