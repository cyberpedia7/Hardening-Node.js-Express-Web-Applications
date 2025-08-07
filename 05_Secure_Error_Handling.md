# Secure Error Handling: Avoiding Information Leakage

Welcome to the secure error handling guide for Node.js Express applications. This section covers implementing secure error handling practices to prevent information leakage and maintain application security.

---

## 🛡️ Overview

Error handling is critical for application security. Poor error handling can expose sensitive information, system details, and application structure to attackers. This guide provides comprehensive error handling practices for secure Node.js applications.

---

## 📦 Required Dependencies

Install the following packages:

```bash
npm install winston express-winston
```

---

## 🔧 Implementation

### 1. Basic Error Handling Setup

Implement secure error handling middleware:

```javascript
const express = require('express');
const winston = require('winston');

const app = express();

// Custom error class
class AppError extends Error {
  constructor(message, statusCode, isOperational = true) {
    super(message);
    this.statusCode = statusCode;
    this.isOperational = isOperational;
    this.status = `${statusCode}`.startsWith('4') ? 'fail' : 'error';
    
    Error.captureStackTrace(this, this.constructor);
  }
}

// Error handling middleware
const errorHandler = (err, req, res, next) => {
  let error = { ...err };
  error.message = err.message;
  
  // Log error
  winston.error({
    message: err.message,
    stack: err.stack,
    url: req.url,
    method: req.method,
    ip: req.ip,
    userAgent: req.get('User-Agent')
  });
  
  // Mongoose bad ObjectId
  if (err.name === 'CastError') {
    const message = 'Resource not found';
    error = new AppError(message, 404);
  }
  
  // Mongoose duplicate key
  if (err.code === 11000) {
    const message = 'Duplicate field value entered';
    error = new AppError(message, 400);
  }
  
  // Mongoose validation error
  if (err.name === 'ValidationError') {
    const message = Object.values(err.errors).map(val => val.message).join(', ');
    error = new AppError(message, 400);
  }
  
  // JWT errors
  if (err.name === 'JsonWebTokenError') {
    const message = 'Invalid token';
    error = new AppError(message, 401);
  }
  
  if (err.name === 'TokenExpiredError') {
    const message = 'Token expired';
    error = new AppError(message, 401);
  }
  
  // Send error response
  res.status(error.statusCode || 500).json({
    success: false,
    error: process.env.NODE_ENV === 'production' 
      ? 'Internal server error' 
      : error.message,
    ...(process.env.NODE_ENV === 'development' && { stack: error.stack })
  });
};

// 404 handler
const notFound = (req, res, next) => {
  const error = new AppError(`Not found - ${req.originalUrl}`, 404);
  next(error);
};

// Apply error handling middleware
app.use(notFound);
app.use(errorHandler);
```

### 2. Secure Logging Configuration

Implement secure logging with Winston:

```javascript
const winston = require('winston');
const path = require('path');

// Configure Winston logger
const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.errors({ stack: true }),
    winston.format.json()
  ),
  defaultMeta: { service: 'nodejs-app' },
  transports: [
    // Write all logs with level 'error' and below to error.log
    new winston.transports.File({ 
      filename: path.join(__dirname, 'logs', 'error.log'), 
      level: 'error',
      maxsize: 5242880, // 5MB
      maxFiles: 5
    }),
    // Write all logs with level 'info' and below to combined.log
    new winston.transports.File({ 
      filename: path.join(__dirname, 'logs', 'combined.log'),
      maxsize: 5242880, // 5MB
      maxFiles: 5
    })
  ]
});

// If we're not in production, log to console as well
if (process.env.NODE_ENV !== 'production') {
  logger.add(new winston.transports.Console({
    format: winston.format.simple()
  }));
}

// Secure logging middleware
const secureLogging = (req, res, next) => {
  // Sanitize sensitive data before logging
  const sanitizedBody = { ...req.body };
  const sensitiveFields = ['password', 'token', 'secret', 'key', 'authorization'];
  
  sensitiveFields.forEach(field => {
    if (sanitizedBody[field]) {
      sanitizedBody[field] = '[REDACTED]';
    }
  });
  
  // Log request (without sensitive data)
  logger.info({
    message: 'HTTP Request',
    method: req.method,
    url: req.url,
    ip: req.ip,
    userAgent: req.get('User-Agent'),
    body: sanitizedBody,
    query: req.query,
    params: req.params
  });
  
  next();
};

app.use(secureLogging);
```

### 3. Environment-Specific Error Responses

Implement environment-specific error handling:

```javascript
// Environment-specific error handler
const environmentErrorHandler = (err, req, res, next) => {
  const isDevelopment = process.env.NODE_ENV === 'development';
  const isProduction = process.env.NODE_ENV === 'production';
  
  let errorResponse = {
    success: false,
    message: 'Something went wrong'
  };
  
  if (isDevelopment) {
    // Development: Include detailed error information
    errorResponse = {
      success: false,
      message: err.message,
      stack: err.stack,
      statusCode: err.statusCode || 500,
      error: err
    };
  } else if (isProduction) {
    // Production: Generic error messages
    if (err.isOperational) {
      errorResponse.message = err.message;
    } else {
      errorResponse.message = 'Internal server error';
    }
  }
  
  // Log error details (even in production, but to secure logs)
  logger.error({
    message: err.message,
    stack: err.stack,
    url: req.url,
    method: req.method,
    ip: req.ip,
    userAgent: req.get('User-Agent'),
    userId: req.user?.id || 'anonymous'
  });
  
  res.status(err.statusCode || 500).json(errorResponse);
};
```

### 4. Input Validation Error Handling

Implement secure input validation error handling:

```javascript
const { validationResult } = require('express-validator');

// Validation error handler
const handleValidationErrors = (req, res, next) => {
  const errors = validationResult(req);
  
  if (!errors.isEmpty()) {
    // Sanitize error messages for production
    const errorMessages = errors.array().map(error => ({
      field: error.param,
      message: process.env.NODE_ENV === 'production' 
        ? 'Invalid input' 
        : error.msg
    }));
    
    return res.status(400).json({
      success: false,
      message: 'Validation failed',
      errors: errorMessages
    });
  }
  
  next();
};

// Apply to routes
app.post('/users', validateUser, handleValidationErrors, (req, res) => {
  // Handle user creation
  res.json({ message: 'User created successfully' });
});
```

### 5. Database Error Handling

Implement secure database error handling:

```javascript
// Database error handler
const handleDatabaseErrors = (err, req, res, next) => {
  let error = err;
  
  // Handle specific database errors
  switch (err.code) {
    case 'ER_DUP_ENTRY':
      error = new AppError('Duplicate entry found', 400);
      break;
    case 'ER_NO_REFERENCED_ROW_2':
      error = new AppError('Referenced record not found', 400);
      break;
    case 'ER_ROW_IS_REFERENCED_2':
      error = new AppError('Cannot delete referenced record', 400);
      break;
    case 'ER_DATA_TOO_LONG':
      error = new AppError('Data too long for column', 400);
      break;
    case 'ER_BAD_FIELD_ERROR':
      error = new AppError('Invalid field name', 400);
      break;
    default:
      // Log unexpected database errors
      logger.error({
        message: 'Database error',
        error: err.message,
        code: err.code,
        sqlState: err.sqlState,
        sqlMessage: err.sqlMessage
      });
      error = new AppError('Database operation failed', 500);
  }
  
  next(error);
};

// Apply database error handling
app.use(handleDatabaseErrors);
```

### 6. Authentication Error Handling

Implement secure authentication error handling:

```javascript
// Authentication error handler
const handleAuthErrors = (err, req, res, next) => {
  let error = err;
  
  // Handle JWT errors
  if (err.name === 'JsonWebTokenError') {
    error = new AppError('Invalid authentication token', 401);
  } else if (err.name === 'TokenExpiredError') {
    error = new AppError('Authentication token expired', 401);
  } else if (err.name === 'NotBeforeError') {
    error = new AppError('Authentication token not active', 401);
  }
  
  // Handle bcrypt errors
  if (err.message === 'Invalid password') {
    error = new AppError('Invalid credentials', 401);
  }
  
  // Handle session errors
  if (err.message === 'Session expired') {
    error = new AppError('Session expired, please login again', 401);
  }
  
  next(error);
};

// Apply authentication error handling
app.use(handleAuthErrors);
```

### 7. Rate Limiting Error Handling

Implement rate limiting error handling:

```javascript
const rateLimit = require('express-rate-limit');

// Rate limiting error handler
const handleRateLimitErrors = (err, req, res, next) => {
  if (err.message && err.message.includes('Too many requests')) {
    return res.status(429).json({
      success: false,
      message: 'Too many requests, please try again later',
      retryAfter: Math.ceil(err.retryAfter / 1000) || 60
    });
  }
  
  next(err);
};

// Apply rate limiting error handling
app.use(handleRateLimitErrors);
```

### 8. Complete Error Handling Implementation

Here's a complete error handling implementation:

```javascript
const express = require('express');
const winston = require('winston');
const path = require('path');

const app = express();

// Custom error class
class AppError extends Error {
  constructor(message, statusCode, isOperational = true) {
    super(message);
    this.statusCode = statusCode;
    this.isOperational = isOperational;
    this.status = `${statusCode}`.startsWith('4') ? 'fail' : 'error';
    
    Error.captureStackTrace(this, this.constructor);
  }
}

// Winston logger configuration
const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.errors({ stack: true }),
    winston.format.json()
  ),
  defaultMeta: { service: 'nodejs-app' },
  transports: [
    new winston.transports.File({ 
      filename: path.join(__dirname, 'logs', 'error.log'), 
      level: 'error',
      maxsize: 5242880,
      maxFiles: 5
    }),
    new winston.transports.File({ 
      filename: path.join(__dirname, 'logs', 'combined.log'),
      maxsize: 5242880,
      maxFiles: 5
    })
  ]
});

if (process.env.NODE_ENV !== 'production') {
  logger.add(new winston.transports.Console({
    format: winston.format.simple()
  }));
}

// Secure logging middleware
const secureLogging = (req, res, next) => {
  const sanitizedBody = { ...req.body };
  const sensitiveFields = ['password', 'token', 'secret', 'key', 'authorization'];
  
  sensitiveFields.forEach(field => {
    if (sanitizedBody[field]) {
      sanitizedBody[field] = '[REDACTED]';
    }
  });
  
  logger.info({
    message: 'HTTP Request',
    method: req.method,
    url: req.url,
    ip: req.ip,
    userAgent: req.get('User-Agent'),
    body: sanitizedBody
  });
  
  next();
};

// Error handling middleware
const errorHandler = (err, req, res, next) => {
  let error = { ...err };
  error.message = err.message;
  
  // Log error securely
  logger.error({
    message: err.message,
    stack: err.stack,
    url: req.url,
    method: req.method,
    ip: req.ip,
    userAgent: req.get('User-Agent'),
    userId: req.user?.id || 'anonymous'
  });
  
  // Handle specific error types
  if (err.name === 'CastError') {
    error = new AppError('Resource not found', 404);
  } else if (err.code === 11000) {
    error = new AppError('Duplicate field value entered', 400);
  } else if (err.name === 'ValidationError') {
    const message = Object.values(err.errors).map(val => val.message).join(', ');
    error = new AppError(message, 400);
  } else if (err.name === 'JsonWebTokenError') {
    error = new AppError('Invalid token', 401);
  } else if (err.name === 'TokenExpiredError') {
    error = new AppError('Token expired', 401);
  }
  
  // Environment-specific error response
  const isDevelopment = process.env.NODE_ENV === 'development';
  
  const errorResponse = {
    success: false,
    message: isDevelopment ? error.message : 'Something went wrong'
  };
  
  if (isDevelopment) {
    errorResponse.stack = error.stack;
    errorResponse.statusCode = error.statusCode || 500;
  }
  
  res.status(error.statusCode || 500).json(errorResponse);
};

// 404 handler
const notFound = (req, res, next) => {
  const error = new AppError(`Not found - ${req.originalUrl}`, 404);
  next(error);
};

// Apply middleware
app.use(secureLogging);
app.use(notFound);
app.use(errorHandler);

// Example route with error handling
app.get('/test-error', (req, res, next) => {
  try {
    // Simulate an error
    throw new AppError('This is a test error', 400);
  } catch (error) {
    next(error);
  }
});

// Example route with validation error handling
app.post('/users', (req, res, next) => {
  try {
    const { email, password } = req.body;
    
    if (!email || !password) {
      throw new AppError('Email and password are required', 400);
    }
    
    if (password.length < 8) {
      throw new AppError('Password must be at least 8 characters', 400);
    }
    
    res.json({ message: 'User created successfully' });
  } catch (error) {
    next(error);
  }
});
```

---

## 🔍 Testing Your Error Handling

Test your error handling implementation:

1. **404 Error Test:**
   ```bash
   curl http://localhost:3000/nonexistent-route
   ```

2. **Validation Error Test:**
   ```bash
   curl -X POST http://localhost:3000/users \
        -H "Content-Type: application/json" \
        -d '{"email":"invalid-email"}'
   ```

3. **Authentication Error Test:**
   ```bash
   curl -X GET http://localhost:3000/protected \
        -H "Authorization: Bearer invalid-token"
   ```

---

## ⚠️ Common Pitfalls

1. **Information Leakage:** Don't expose sensitive information in error messages
2. **Missing Error Logging:** Always log errors for debugging and monitoring
3. **Insecure Error Responses:** Use generic error messages in production
4. **Missing Error Boundaries:** Implement proper error boundaries
5. **Incomplete Error Handling:** Handle all types of errors appropriately
6. **Sensitive Data in Logs:** Never log sensitive information like passwords or tokens

---

## 🔗 Additional Resources

* [OWASP Error Handling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
* [Winston Documentation](https://github.com/winstonjs/winston)
* [Express Error Handling](https://expressjs.com/en/guide/error-handling.html)
* [Node.js Error Handling Best Practices](https://nodejs.org/en/docs/guides/error-handling/)

---

## 📋 Checklist

- [ ] Custom error class implemented
- [ ] Secure logging configured
- [ ] Environment-specific error responses
- [ ] Input validation error handling
- [ ] Database error handling
- [ ] Authentication error handling
- [ ] Rate limiting error handling
- [ ] 404 error handling
- [ ] Sensitive data redaction in logs
- [ ] Error monitoring and alerting

---

© 2025 Cyberpedia. All Rights Reserved.
