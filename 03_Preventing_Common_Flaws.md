# Preventing Common Flaws: Mitigating XSS, CSRF, and Injection

Welcome to the guide for preventing common web application vulnerabilities in Node.js Express applications. This section covers Cross-Site Scripting (XSS), Cross-Site Request Forgery (CSRF), SQL injection, and other injection attacks.

---

## 🛡️ Overview

Common web application vulnerabilities can be devastating if not properly mitigated. This guide provides practical implementations for preventing the most common attack vectors in Node.js applications.

---

## 📦 Required Dependencies

Install the following packages:

```bash
npm install express-validator xss-clean csurf sql-injection-validator
```

---

## 🔧 Implementation

### 1. Cross-Site Scripting (XSS) Prevention

Implement XSS protection using multiple layers:

```javascript
const express = require('express');
const xss = require('xss-clean');
const helmet = require('helmet');

const app = express();

// XSS protection middleware
app.use(xss());

// Content Security Policy (CSP) headers
app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    styleSrc: ["'self'", "'unsafe-inline'"],
    scriptSrc: ["'self'"],
    imgSrc: ["'self'", "data:", "https:"],
    connectSrc: ["'self'"],
    fontSrc: ["'self'"],
    objectSrc: ["'none'"],
    mediaSrc: ["'self'"],
    frameSrc: ["'none'"],
  },
}));

// Input sanitization middleware
const sanitizeInput = (req, res, next) => {
  // Sanitize body parameters
  if (req.body) {
    Object.keys(req.body).forEach(key => {
      if (typeof req.body[key] === 'string') {
        req.body[key] = req.body[key]
          .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '')
          .replace(/javascript:/gi, '')
          .replace(/on\w+\s*=/gi, '');
      }
    });
  }
  
  // Sanitize query parameters
  if (req.query) {
    Object.keys(req.query).forEach(key => {
      if (typeof req.query[key] === 'string') {
        req.query[key] = req.query[key]
          .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '')
          .replace(/javascript:/gi, '')
          .replace(/on\w+\s*=/gi, '');
      }
    });
  }
  
  next();
};

app.use(sanitizeInput);
```

### 2. Cross-Site Request Forgery (CSRF) Protection

Implement CSRF protection using tokens:

```javascript
const csrf = require('csurf');
const cookieParser = require('cookie-parser');

// CSRF protection middleware
app.use(cookieParser());
app.use(csrf({ cookie: true }));

// CSRF error handler
app.use((err, req, res, next) => {
  if (err.code === 'EBADCSRFTOKEN') {
    return res.status(403).json({ error: 'CSRF token validation failed' });
  }
  next(err);
});

// Route to get CSRF token
app.get('/csrf-token', (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

// Protected route example
app.post('/api/data', (req, res) => {
  // CSRF token is automatically validated
  res.json({ message: 'Data saved successfully' });
});
```

### 3. SQL Injection Prevention

Implement SQL injection protection:

```javascript
const { body, validationResult } = require('express-validator');

// SQL injection validation middleware
const validateSQLInjection = [
  body('*').custom((value, { req }) => {
    if (typeof value === 'string') {
      // Check for common SQL injection patterns
      const sqlPatterns = [
        /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b)/i,
        /(\b(or|and)\b\s+\d+\s*[=<>])/i,
        /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*\(/i,
        /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*--)/i,
        /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*\/\*)/i,
        /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*#)/i
      ];
      
      for (const pattern of sqlPatterns) {
        if (pattern.test(value)) {
          throw new Error('Potential SQL injection detected');
        }
      }
    }
    return true;
  }),
  (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }
    next();
  }
];

// Parameterized query example (using a database library)
const { Pool } = require('pg');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

// Safe query execution
const safeQuery = async (text, params) => {
  try {
    const result = await pool.query(text, params);
    return result;
  } catch (error) {
    throw new Error('Database query failed');
  }
};

// Example of safe query usage
app.get('/users/:id', validateSQLInjection, async (req, res) => {
  try {
    const { id } = req.params;
    const query = 'SELECT * FROM users WHERE id = $1';
    const result = await safeQuery(query, [id]);
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: 'Database error' });
  }
});
```

### 4. NoSQL Injection Prevention

Implement NoSQL injection protection for MongoDB:

```javascript
const { MongoClient } = require('mongodb');

// NoSQL injection validation
const validateNoSQLInjection = (req, res, next) => {
  const sanitizeValue = (value) => {
    if (typeof value === 'string') {
      // Remove MongoDB operators
      return value.replace(/\$[a-zA-Z]+/g, '');
    }
    return value;
  };
  
  // Sanitize body
  if (req.body) {
    Object.keys(req.body).forEach(key => {
      req.body[key] = sanitizeValue(req.body[key]);
    });
  }
  
  // Sanitize query
  if (req.query) {
    Object.keys(req.query).forEach(key => {
      req.query[key] = sanitizeValue(req.query[key]);
    });
  }
  
  next();
};

app.use(validateNoSQLInjection);

// Safe MongoDB query example
app.get('/users', async (req, res) => {
  try {
    const client = new MongoClient(process.env.MONGODB_URI);
    await client.connect();
    
    const db = client.db('myapp');
    const collection = db.collection('users');
    
    // Use parameterized queries
    const query = { name: req.query.name };
    const result = await collection.find(query).toArray();
    
    await client.close();
    res.json(result);
  } catch (error) {
    res.status(500).json({ error: 'Database error' });
  }
});
```

### 5. Command Injection Prevention

Implement command injection protection:

```javascript
const { exec } = require('child_process');
const { promisify } = require('util');

const execAsync = promisify(exec);

// Command injection validation
const validateCommandInjection = (req, res, next) => {
  const dangerousPatterns = [
    /[;&|`$(){}[\]]/g,
    /\b(cat|ls|pwd|whoami|id|uname|ps|top|kill|rm|cp|mv|chmod|chown)\b/gi,
    /\b(nc|netcat|telnet|ssh|scp|wget|curl|ftp)\b/gi
  ];
  
  const sanitizeInput = (input) => {
    if (typeof input === 'string') {
      let sanitized = input;
      dangerousPatterns.forEach(pattern => {
        sanitized = sanitized.replace(pattern, '');
      });
      return sanitized;
    }
    return input;
  };
  
  // Sanitize all inputs
  if (req.body) {
    Object.keys(req.body).forEach(key => {
      req.body[key] = sanitizeInput(req.body[key]);
    });
  }
  
  if (req.query) {
    Object.keys(req.query).forEach(key => {
      req.query[key] = sanitizeInput(req.query[key]);
    });
  }
  
  next();
};

app.use(validateCommandInjection);

// Safe command execution example
app.post('/execute', async (req, res) => {
  try {
    const { command } = req.body;
    
    // Whitelist allowed commands
    const allowedCommands = ['echo', 'date', 'whoami'];
    const commandName = command.split(' ')[0];
    
    if (!allowedCommands.includes(commandName)) {
      return res.status(400).json({ error: 'Command not allowed' });
    }
    
    const { stdout, stderr } = await execAsync(command);
    res.json({ output: stdout, error: stderr });
  } catch (error) {
    res.status(500).json({ error: 'Command execution failed' });
  }
});
```

### 6. Input Validation and Sanitization

Implement comprehensive input validation:

```javascript
const { body, param, query, validationResult } = require('express-validator');

// Comprehensive validation middleware
const validateUserInput = [
  body('email')
    .isEmail()
    .normalizeEmail()
    .withMessage('Invalid email address'),
  
  body('username')
    .isLength({ min: 3, max: 30 })
    .matches(/^[a-zA-Z0-9_]+$/)
    .withMessage('Username must be 3-30 characters and contain only letters, numbers, and underscores'),
  
  body('password')
    .isLength({ min: 8 })
    .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/)
    .withMessage('Password must be at least 8 characters and contain uppercase, lowercase, number, and special character'),
  
  body('age')
    .optional()
    .isInt({ min: 0, max: 150 })
    .withMessage('Age must be a valid number between 0 and 150'),
  
  param('id')
    .isUUID()
    .withMessage('Invalid ID format'),
  
  query('page')
    .optional()
    .isInt({ min: 1 })
    .withMessage('Page must be a positive integer'),
  
  (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }
    next();
  }
];

// Apply validation to routes
app.post('/users', validateUserInput, (req, res) => {
  // Handle user creation
  res.json({ message: 'User created successfully' });
});
```

### 7. Complete Security Implementation

Here's a complete security implementation:

```javascript
const express = require('express');
const helmet = require('helmet');
const xss = require('xss-clean');
const csrf = require('csurf');
const cookieParser = require('cookie-parser');
const { body, validationResult } = require('express-validator');

const app = express();

// Security headers
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:", "https:"],
      connectSrc: ["'self'"],
      fontSrc: ["'self'"],
      objectSrc: ["'none'"],
      mediaSrc: ["'self'"],
      frameSrc: ["'none'"],
    },
  },
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  },
  noSniff: true,
  referrerPolicy: { policy: "strict-origin-when-cross-origin" }
}));

// XSS protection
app.use(xss());

// Cookie parser
app.use(cookieParser());

// CSRF protection
app.use(csrf({ cookie: true }));

// CSRF error handler
app.use((err, req, res, next) => {
  if (err.code === 'EBADCSRFTOKEN') {
    return res.status(403).json({ error: 'CSRF token validation failed' });
  }
  next(err);
});

// Input sanitization
const sanitizeInput = (req, res, next) => {
  const sanitizeValue = (value) => {
    if (typeof value === 'string') {
      return value
        .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '')
        .replace(/javascript:/gi, '')
        .replace(/on\w+\s*=/gi, '')
        .replace(/\$[a-zA-Z]+/g, '')
        .replace(/[;&|`$(){}[\]]/g, '');
    }
    return value;
  };
  
  if (req.body) {
    Object.keys(req.body).forEach(key => {
      req.body[key] = sanitizeValue(req.body[key]);
    });
  }
  
  if (req.query) {
    Object.keys(req.query).forEach(key => {
      req.query[key] = sanitizeValue(req.query[key]);
    });
  }
  
  next();
};

app.use(sanitizeInput);

// Validation middleware
const validateUser = [
  body('email').isEmail().normalizeEmail(),
  body('username').isLength({ min: 3, max: 30 }).matches(/^[a-zA-Z0-9_]+$/),
  body('password').isLength({ min: 8 }).matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/),
  (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }
    next();
  }
];

// Routes
app.get('/csrf-token', (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

app.post('/users', validateUser, (req, res) => {
  res.json({ message: 'User created successfully' });
});
```

---

## 🔍 Testing Your Security Implementation

Test your security implementation:

1. **XSS Test:**
   ```bash
   curl -X POST http://localhost:3000/users \
        -H "Content-Type: application/json" \
        -d '{"username":"<script>alert(\"xss\")</script>","email":"test@example.com","password":"Password123!"}'
   ```

2. **CSRF Test:**
   ```bash
   curl -X POST http://localhost:3000/users \
        -H "Content-Type: application/json" \
        -d '{"username":"test","email":"test@example.com","password":"Password123!"}'
   ```

3. **SQL Injection Test:**
   ```bash
   curl "http://localhost:3000/users/1%27%20OR%20%271%27%3D%271"
   ```

---

## ⚠️ Common Pitfalls

1. **Incomplete Input Validation:** Always validate and sanitize all inputs
2. **Missing CSRF Protection:** Implement CSRF tokens for state-changing operations
3. **Insecure Database Queries:** Use parameterized queries or ORMs
4. **Overly Permissive CSP:** Configure CSP headers appropriately
5. **Missing Output Encoding:** Encode output to prevent XSS
6. **Insecure Error Handling:** Don't expose sensitive information in error messages

---

## 🔗 Additional Resources

* [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
* [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
* [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
* [Express Validator Documentation](https://express-validator.github.io/)

---

## 📋 Checklist

- [ ] XSS protection implemented with xss-clean
- [ ] Content Security Policy headers configured
- [ ] CSRF protection with tokens implemented
- [ ] SQL injection prevention with parameterized queries
- [ ] NoSQL injection prevention implemented
- [ ] Command injection prevention implemented
- [ ] Input validation and sanitization implemented
- [ ] Output encoding implemented
- [ ] Error handling secured
- [ ] Security headers configured

---

© 2025 Cyberpedia. All Rights Reserved.
