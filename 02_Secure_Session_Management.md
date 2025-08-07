# Secure Session Management: Configuring Cookies and Sessions

Welcome to the secure session management guide for Node.js Express applications. This section covers implementing secure session handling, cookie configuration, and authentication patterns.

---

## 🛡️ Overview

Session management is critical for maintaining user state and authentication in web applications. Poor session management can lead to session hijacking, session fixation, and unauthorized access to user accounts.

---

## 📦 Required Dependencies

Install the following packages:

```bash
npm install express-session cookie-parser bcryptjs jsonwebtoken
```

---

## 🔧 Implementation

### 1. Session Configuration

Configure Express sessions with secure settings:

```javascript
const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');

const app = express();

// Cookie parser middleware
app.use(cookieParser());

// Session configuration
app.use(session({
  secret: process.env.SESSION_SECRET || 'your-secret-key-here',
  name: 'sessionId', // Change default cookie name
  cookie: {
    httpOnly: true, // Prevents XSS attacks
    secure: process.env.NODE_ENV === 'production', // HTTPS only in production
    sameSite: 'strict', // Prevents CSRF attacks
    maxAge: 24 * 60 * 60 * 1000, // 24 hours
    path: '/',
    domain: process.env.COOKIE_DOMAIN || undefined
  },
  resave: false, // Don't save session if unmodified
  saveUninitialized: false, // Don't create session until something stored
  rolling: true, // Reset expiration on every request
  unset: 'destroy' // Destroy session when unset
}));
```

### 2. Secure Cookie Configuration

Implement secure cookie handling:

```javascript
// Secure cookie configuration
const cookieOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'strict',
  maxAge: 24 * 60 * 60 * 1000, // 24 hours
  path: '/',
  domain: process.env.COOKIE_DOMAIN || undefined,
  signed: true // Use signed cookies
};

// Set signed cookie secret
app.use(cookieParser(process.env.COOKIE_SECRET || 'your-cookie-secret'));

// Example of setting secure cookies
app.post('/login', (req, res) => {
  // After successful authentication
  res.cookie('authToken', token, cookieOptions);
  res.json({ message: 'Login successful' });
});

// Example of clearing cookies
app.post('/logout', (req, res) => {
  res.clearCookie('authToken', { path: '/' });
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({ error: 'Logout failed' });
    }
    res.json({ message: 'Logout successful' });
  });
});
```

### 3. Session Store Configuration

Use a secure session store (Redis recommended for production):

```javascript
const RedisStore = require('connect-redis').default;
const redis = require('redis');

// Redis client configuration
const redisClient = redis.createClient({
  host: process.env.REDIS_HOST || 'localhost',
  port: process.env.REDIS_PORT || 6379,
  password: process.env.REDIS_PASSWORD,
  tls: process.env.NODE_ENV === 'production' ? {} : undefined
});

// Session store with Redis
const sessionStore = new RedisStore({
  client: redisClient,
  prefix: 'sess:',
  ttl: 86400 // 24 hours
});

app.use(session({
  store: sessionStore,
  secret: process.env.SESSION_SECRET,
  name: 'sessionId',
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 24 * 60 * 60 * 1000,
    path: '/',
    domain: process.env.COOKIE_DOMAIN || undefined
  },
  resave: false,
  saveUninitialized: false,
  rolling: true,
  unset: 'destroy'
}));
```

### 4. Authentication Middleware

Implement secure authentication middleware:

```javascript
// Authentication middleware
const authenticateUser = (req, res, next) => {
  // Check if user is authenticated via session
  if (!req.session.userId) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  
  // Check if session is still valid
  if (req.session.lastActivity && 
      Date.now() - req.session.lastActivity > 30 * 60 * 1000) { // 30 minutes
    req.session.destroy((err) => {
      if (err) {
        return res.status(500).json({ error: 'Session cleanup failed' });
      }
      return res.status(401).json({ error: 'Session expired' });
    });
    return;
  }
  
  // Update last activity
  req.session.lastActivity = Date.now();
  next();
};

// Role-based authorization middleware
const authorizeRole = (roles) => {
  return (req, res, next) => {
    if (!req.session.userId) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    
    if (!roles.includes(req.session.userRole)) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }
    
    next();
  };
};
```

### 5. Password Security

Implement secure password handling:

```javascript
const bcrypt = require('bcryptjs');

// Password hashing
const hashPassword = async (password) => {
  const saltRounds = 12;
  return await bcrypt.hash(password, saltRounds);
};

// Password verification
const verifyPassword = async (password, hash) => {
  return await bcrypt.compare(password, hash);
};

// Password validation middleware
const validatePassword = (req, res, next) => {
  const { password } = req.body;
  
  // Password requirements
  const minLength = 8;
  const hasUpperCase = /[A-Z]/.test(password);
  const hasLowerCase = /[a-z]/.test(password);
  const hasNumbers = /\d/.test(password);
  const hasSpecialChar = /[!@#$%^&*(),.?":{}|<>]/.test(password);
  
  if (password.length < minLength) {
    return res.status(400).json({ error: 'Password must be at least 8 characters long' });
  }
  
  if (!hasUpperCase || !hasLowerCase || !hasNumbers || !hasSpecialChar) {
    return res.status(400).json({ 
      error: 'Password must contain uppercase, lowercase, number, and special character' 
    });
  }
  
  next();
};
```

### 6. JWT Implementation

Implement JWT for stateless authentication:

```javascript
const jwt = require('jsonwebtoken');

// JWT configuration
const JWT_SECRET = process.env.JWT_SECRET || 'your-jwt-secret';
const JWT_EXPIRES_IN = '24h';

// Generate JWT token
const generateToken = (userId, role) => {
  return jwt.sign(
    { userId, role, iat: Date.now() },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );
};

// Verify JWT token
const verifyToken = (token) => {
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch (error) {
    return null;
  }
};

// JWT authentication middleware
const authenticateJWT = (req, res, next) => {
  const authHeader = req.headers.authorization;
  
  if (!authHeader) {
    return res.status(401).json({ error: 'Authorization header required' });
  }
  
  const token = authHeader.split(' ')[1]; // Bearer TOKEN
  
  if (!token) {
    return res.status(401).json({ error: 'Token required' });
  }
  
  const decoded = verifyToken(token);
  if (!decoded) {
    return res.status(401).json({ error: 'Invalid token' });
  }
  
  req.user = decoded;
  next();
};
```

### 7. Complete Session Management Setup

Here's a complete session management setup:

```javascript
const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();

// Environment variables
const SESSION_SECRET = process.env.SESSION_SECRET || 'your-session-secret';
const COOKIE_SECRET = process.env.COOKIE_SECRET || 'your-cookie-secret';
const JWT_SECRET = process.env.JWT_SECRET || 'your-jwt-secret';

// Cookie parser
app.use(cookieParser(COOKIE_SECRET));

// Session configuration
app.use(session({
  secret: SESSION_SECRET,
  name: 'sessionId',
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 24 * 60 * 60 * 1000,
    path: '/',
    domain: process.env.COOKIE_DOMAIN || undefined
  },
  resave: false,
  saveUninitialized: false,
  rolling: true,
  unset: 'destroy'
}));

// Authentication routes
app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  
  try {
    // Validate user credentials (implement your own logic)
    const user = await validateUserCredentials(email, password);
    
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    
    // Set session
    req.session.userId = user.id;
    req.session.userRole = user.role;
    req.session.lastActivity = Date.now();
    
    // Generate JWT token
    const token = generateToken(user.id, user.role);
    
    // Set secure cookie
    res.cookie('authToken', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 24 * 60 * 60 * 1000,
      path: '/',
      signed: true
    });
    
    res.json({ message: 'Login successful', user: { id: user.id, email: user.email, role: user.role } });
  } catch (error) {
    res.status(500).json({ error: 'Login failed' });
  }
});

app.post('/logout', (req, res) => {
  // Clear session
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({ error: 'Logout failed' });
    }
    
    // Clear cookie
    res.clearCookie('authToken', { path: '/' });
    res.json({ message: 'Logout successful' });
  });
});

// Protected route example
app.get('/protected', authenticateUser, (req, res) => {
  res.json({ message: 'Access granted', user: req.session.userId });
});
```

---

## 🔍 Testing Your Session Management

Test your session management implementation:

1. **Session Creation Test:**
   ```bash
   curl -X POST http://localhost:3000/login \
        -H "Content-Type: application/json" \
        -d '{"email":"user@example.com","password":"password123"}' \
        -c cookies.txt
   ```

2. **Session Validation Test:**
   ```bash
   curl -X GET http://localhost:3000/protected \
        -b cookies.txt
   ```

3. **Session Expiration Test:**
   ```bash
   # Wait for session to expire, then test
   curl -X GET http://localhost:3000/protected \
        -b cookies.txt
   ```

---

## ⚠️ Common Pitfalls

1. **Weak Session Secrets:** Use strong, random secrets for sessions
2. **Insecure Cookies:** Always use `httpOnly`, `secure`, and `sameSite` flags
3. **Session Fixation:** Regenerate session IDs after login
4. **Missing Session Cleanup:** Implement proper session cleanup
5. **Insecure JWT Storage:** Store JWTs in httpOnly cookies, not localStorage
6. **Missing CSRF Protection:** Implement CSRF tokens for state-changing operations

---

## 🔗 Additional Resources

* [Express Session Documentation](https://github.com/expressjs/session)
* [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
* [JWT Best Practices](https://auth0.com/blog/a-look-at-the-latest-draft-for-jwt-bcp/)
* [Redis Session Store](https://github.com/tj/connect-redis)

---

## 📋 Checklist

- [ ] Secure session configuration implemented
- [ ] HttpOnly cookies configured
- [ ] Secure and SameSite flags set
- [ ] Session store configured (Redis recommended)
- [ ] Authentication middleware implemented
- [ ] Password hashing with bcrypt
- [ ] JWT implementation (if needed)
- [ ] Session cleanup on logout
- [ ] Session expiration handling
- [ ] Role-based authorization
- [ ] CSRF protection implemented

---

© 2025 Cyberpedia. All Rights Reserved.
