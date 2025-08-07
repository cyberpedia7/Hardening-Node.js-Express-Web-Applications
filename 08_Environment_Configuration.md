# Environment Configuration: Securing Your Application Settings

Welcome to the environment configuration guide for Node.js Express applications. This section covers securing environment variables, configuration management, and deployment security practices.

---

## 🛡️ Overview

Environment configuration is critical for application security. Poor configuration management can expose sensitive information, database credentials, and API keys. This guide provides comprehensive practices for securing your application configuration.

---

## 📦 Required Dependencies

Install the following packages:

```bash
npm install dotenv joi config
```

---

## 🔧 Implementation

### 1. Environment Variables Security

Implement secure environment variable management:

```javascript
// config/env.js
const path = require('path');
const dotenv = require('dotenv');

// Load environment variables based on NODE_ENV
const envFile = process.env.NODE_ENV === 'production' 
  ? '.env.production' 
  : process.env.NODE_ENV === 'test' 
    ? '.env.test' 
    : '.env';

dotenv.config({ path: path.join(process.cwd(), envFile) });

// Environment validation schema
const envSchema = {
  NODE_ENV: {
    required: true,
    allowed: ['development', 'production', 'test']
  },
  PORT: {
    required: true,
    type: 'number',
    min: 1,
    max: 65535
  },
  SESSION_SECRET: {
    required: true,
    minLength: 32
  },
  COOKIE_SECRET: {
    required: true,
    minLength: 32
  },
  JWT_SECRET: {
    required: true,
    minLength: 32
  },
  DATABASE_URL: {
    required: true,
    pattern: /^postgresql:\/\/.+/
  },
  REDIS_HOST: {
    required: false,
    default: 'localhost'
  },
  REDIS_PORT: {
    required: false,
    type: 'number',
    default: 6379
  },
  REDIS_PASSWORD: {
    required: false
  },
  ALLOWED_ORIGINS: {
    required: true
  },
  LOG_LEVEL: {
    required: false,
    allowed: ['error', 'warn', 'info', 'debug'],
    default: 'info'
  }
};

// Validate environment variables
const validateEnv = () => {
  const missing = [];
  const invalid = [];

  Object.entries(envSchema).forEach(([key, schema]) => {
    const value = process.env[key];
    
    if (schema.required && !value) {
      missing.push(key);
      return;
    }

    if (value) {
      // Type validation
      if (schema.type === 'number') {
        const numValue = parseInt(value);
        if (isNaN(numValue)) {
          invalid.push(`${key} must be a number`);
        } else if (schema.min && numValue < schema.min) {
          invalid.push(`${key} must be at least ${schema.min}`);
        } else if (schema.max && numValue > schema.max) {
          invalid.push(`${key} must be at most ${schema.max}`);
        }
      }

      // Length validation
      if (schema.minLength && value.length < schema.minLength) {
        invalid.push(`${key} must be at least ${schema.minLength} characters`);
      }

      // Pattern validation
      if (schema.pattern && !schema.pattern.test(value)) {
        invalid.push(`${key} format is invalid`);
      }

      // Allowed values validation
      if (schema.allowed && !schema.allowed.includes(value)) {
        invalid.push(`${key} must be one of: ${schema.allowed.join(', ')}`);
      }
    }
  });

  if (missing.length > 0) {
    throw new Error(`Missing required environment variables: ${missing.join(', ')}`);
  }

  if (invalid.length > 0) {
    throw new Error(`Invalid environment variables: ${invalid.join(', ')}`);
  }
};

// Initialize environment validation
validateEnv();

module.exports = {
  NODE_ENV: process.env.NODE_ENV,
  PORT: parseInt(process.env.PORT) || 3000,
  SESSION_SECRET: process.env.SESSION_SECRET,
  COOKIE_SECRET: process.env.COOKIE_SECRET,
  JWT_SECRET: process.env.JWT_SECRET,
  DATABASE_URL: process.env.DATABASE_URL,
  REDIS_HOST: process.env.REDIS_HOST || 'localhost',
  REDIS_PORT: parseInt(process.env.REDIS_PORT) || 6379,
  REDIS_PASSWORD: process.env.REDIS_PASSWORD,
  ALLOWED_ORIGINS: process.env.ALLOWED_ORIGINS?.split(',') || ['http://localhost:3000'],
  LOG_LEVEL: process.env.LOG_LEVEL || 'info'
};
```

### 2. Configuration Management

Implement secure configuration management:

```javascript
// config/index.js
const Joi = require('joi');
const path = require('path');

// Configuration schema
const configSchema = Joi.object({
  app: Joi.object({
    name: Joi.string().default('Secure Node.js App'),
    version: Joi.string().default('1.0.0'),
    port: Joi.number().port().default(3000),
    env: Joi.string().valid('development', 'production', 'test').required(),
    host: Joi.string().default('localhost')
  }),
  
  security: Joi.object({
    sessionSecret: Joi.string().min(32).required(),
    cookieSecret: Joi.string().min(32).required(),
    jwtSecret: Joi.string().min(32).required(),
    bcryptRounds: Joi.number().min(10).max(14).default(12),
    rateLimitWindow: Joi.number().default(15 * 60 * 1000), // 15 minutes
    rateLimitMax: Joi.number().default(100),
    corsOrigins: Joi.array().items(Joi.string()).default(['http://localhost:3000'])
  }),
  
  database: Joi.object({
    url: Joi.string().uri().required(),
    ssl: Joi.boolean().default(false),
    pool: Joi.object({
      min: Joi.number().default(2),
      max: Joi.number().default(10)
    })
  }),
  
  redis: Joi.object({
    host: Joi.string().default('localhost'),
    port: Joi.number().port().default(6379),
    password: Joi.string().optional(),
    tls: Joi.boolean().default(false)
  }),
  
  logging: Joi.object({
    level: Joi.string().valid('error', 'warn', 'info', 'debug').default('info'),
    file: Joi.object({
      enabled: Joi.boolean().default(true),
      path: Joi.string().default('./logs'),
      maxSize: Joi.number().default(5242880), // 5MB
      maxFiles: Joi.number().default(5)
    })
  }),
  
  fileUpload: Joi.object({
    maxSize: Joi.number().default(5 * 1024 * 1024), // 5MB
    allowedTypes: Joi.array().items(Joi.string()).default([
      'image/jpeg',
      'image/png',
      'image/gif',
      'application/pdf',
      'text/plain'
    ]),
    storagePath: Joi.string().default('./uploads')
  })
});

// Load configuration
const loadConfig = () => {
  const config = {
    app: {
      name: process.env.APP_NAME || 'Secure Node.js App',
      version: process.env.APP_VERSION || '1.0.0',
      port: parseInt(process.env.PORT) || 3000,
      env: process.env.NODE_ENV || 'development',
      host: process.env.HOST || 'localhost'
    },
    
    security: {
      sessionSecret: process.env.SESSION_SECRET,
      cookieSecret: process.env.COOKIE_SECRET,
      jwtSecret: process.env.JWT_SECRET,
      bcryptRounds: parseInt(process.env.BCRYPT_ROUNDS) || 12,
      rateLimitWindow: parseInt(process.env.RATE_LIMIT_WINDOW) || 15 * 60 * 1000,
      rateLimitMax: parseInt(process.env.RATE_LIMIT_MAX) || 100,
      corsOrigins: process.env.ALLOWED_ORIGINS?.split(',') || ['http://localhost:3000']
    },
    
    database: {
      url: process.env.DATABASE_URL,
      ssl: process.env.NODE_ENV === 'production',
      pool: {
        min: parseInt(process.env.DB_POOL_MIN) || 2,
        max: parseInt(process.env.DB_POOL_MAX) || 10
      }
    },
    
    redis: {
      host: process.env.REDIS_HOST || 'localhost',
      port: parseInt(process.env.REDIS_PORT) || 6379,
      password: process.env.REDIS_PASSWORD,
      tls: process.env.NODE_ENV === 'production'
    },
    
    logging: {
      level: process.env.LOG_LEVEL || 'info',
      file: {
        enabled: process.env.LOG_FILE_ENABLED !== 'false',
        path: process.env.LOG_FILE_PATH || './logs',
        maxSize: parseInt(process.env.LOG_FILE_MAX_SIZE) || 5242880,
        maxFiles: parseInt(process.env.LOG_FILE_MAX_FILES) || 5
      }
    },
    
    fileUpload: {
      maxSize: parseInt(process.env.FILE_UPLOAD_MAX_SIZE) || 5 * 1024 * 1024,
      allowedTypes: process.env.FILE_UPLOAD_ALLOWED_TYPES?.split(',') || [
        'image/jpeg',
        'image/png',
        'image/gif',
        'application/pdf',
        'text/plain'
      ],
      storagePath: process.env.FILE_UPLOAD_STORAGE_PATH || './uploads'
    }
  };

  // Validate configuration
  const { error, value } = configSchema.validate(config, { abortEarly: false });
  
  if (error) {
    const errorMessages = error.details.map(detail => detail.message);
    throw new Error(`Configuration validation failed: ${errorMessages.join(', ')}`);
  }

  return value;
};

module.exports = loadConfig();
```

### 3. Secure Environment Files

Create secure environment file templates:

```bash
# .env.example
# Application Configuration
NODE_ENV=development
PORT=3000
HOST=localhost
APP_NAME=Secure Node.js App
APP_VERSION=1.0.0

# Security Configuration
SESSION_SECRET=your-super-secret-session-key-at-least-32-characters-long
COOKIE_SECRET=your-super-secret-cookie-key-at-least-32-characters-long
JWT_SECRET=your-super-secret-jwt-key-at-least-32-characters-long
BCRYPT_ROUNDS=12

# Rate Limiting
RATE_LIMIT_WINDOW=900000
RATE_LIMIT_MAX=100

# CORS Configuration
ALLOWED_ORIGINS=http://localhost:3000,http://localhost:3001

# Database Configuration
DATABASE_URL=postgresql://username:password@localhost:5432/database_name
DB_POOL_MIN=2
DB_POOL_MAX=10

# Redis Configuration
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_PASSWORD=

# Logging Configuration
LOG_LEVEL=info
LOG_FILE_ENABLED=true
LOG_FILE_PATH=./logs
LOG_FILE_MAX_SIZE=5242880
LOG_FILE_MAX_FILES=5

# File Upload Configuration
FILE_UPLOAD_MAX_SIZE=5242880
FILE_UPLOAD_ALLOWED_TYPES=image/jpeg,image/png,image/gif,application/pdf,text/plain
FILE_UPLOAD_STORAGE_PATH=./uploads
```

### 4. Environment-Specific Configuration

Implement environment-specific configurations:

```javascript
// config/environments/development.js
module.exports = {
  app: {
    name: 'Secure Node.js App (Development)',
    port: 3000,
    host: 'localhost'
  },
  
  security: {
    bcryptRounds: 10, // Lower for development
    rateLimitMax: 1000, // Higher for development
    corsOrigins: ['http://localhost:3000', 'http://localhost:3001']
  },
  
  logging: {
    level: 'debug',
    file: {
      enabled: true
    }
  },
  
  database: {
    ssl: false
  },
  
  redis: {
    tls: false
  }
};

// config/environments/production.js
module.exports = {
  app: {
    name: 'Secure Node.js App',
    port: process.env.PORT || 3000,
    host: process.env.HOST || '0.0.0.0'
  },
  
  security: {
    bcryptRounds: 12,
    rateLimitMax: 100,
    corsOrigins: process.env.ALLOWED_ORIGINS?.split(',') || []
  },
  
  logging: {
    level: 'info',
    file: {
      enabled: true
    }
  },
  
  database: {
    ssl: true
  },
  
  redis: {
    tls: true
  }
};

// config/environments/test.js
module.exports = {
  app: {
    name: 'Secure Node.js App (Test)',
    port: 3001,
    host: 'localhost'
  },
  
  security: {
    bcryptRounds: 4, // Very low for tests
    rateLimitMax: 10000, // Very high for tests
    corsOrigins: ['http://localhost:3001']
  },
  
  logging: {
    level: 'error',
    file: {
      enabled: false
    }
  },
  
  database: {
    ssl: false
  },
  
  redis: {
    tls: false
  }
};
```

### 5. Configuration Validation Middleware

Implement configuration validation middleware:

```javascript
// middleware/config-validation.js
const config = require('../config');

const validateConfig = (req, res, next) => {
  // Check if required configuration is loaded
  const requiredConfig = [
    'security.sessionSecret',
    'security.cookieSecret',
    'security.jwtSecret',
    'database.url'
  ];

  const missing = [];
  
  requiredConfig.forEach(path => {
    const value = path.split('.').reduce((obj, key) => obj?.[key], config);
    if (!value) {
      missing.push(path);
    }
  });

  if (missing.length > 0) {
    return res.status(500).json({
      error: 'Configuration error',
      message: `Missing required configuration: ${missing.join(', ')}`
    });
  }

  next();
};

module.exports = validateConfig;
```

### 6. Secure Configuration Loading

Implement secure configuration loading:

```javascript
// utils/config-loader.js
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class SecureConfigLoader {
  constructor() {
    this.configPath = path.join(process.cwd(), 'config');
    this.secretsPath = path.join(process.cwd(), '.secrets');
  }

  // Load configuration securely
  loadConfig() {
    const env = process.env.NODE_ENV || 'development';
    const configFile = path.join(this.configPath, `${env}.js`);
    
    if (!fs.existsSync(configFile)) {
      throw new Error(`Configuration file not found: ${configFile}`);
    }

    const config = require(configFile);
    
    // Validate configuration
    this.validateConfig(config);
    
    // Load secrets if they exist
    if (fs.existsSync(this.secretsPath)) {
      const secrets = this.loadSecrets();
      return this.mergeConfig(config, secrets);
    }

    return config;
  }

  // Load secrets from secure storage
  loadSecrets() {
    try {
      const secretsContent = fs.readFileSync(this.secretsPath, 'utf8');
      const secrets = JSON.parse(secretsContent);
      
      // Validate secrets
      this.validateSecrets(secrets);
      
      return secrets;
    } catch (error) {
      throw new Error(`Failed to load secrets: ${error.message}`);
    }
  }

  // Validate configuration
  validateConfig(config) {
    const required = ['app', 'security', 'database'];
    
    required.forEach(section => {
      if (!config[section]) {
        throw new Error(`Missing required configuration section: ${section}`);
      }
    });

    // Validate security configuration
    if (!config.security.sessionSecret || config.security.sessionSecret.length < 32) {
      throw new Error('Session secret must be at least 32 characters long');
    }

    if (!config.security.cookieSecret || config.security.cookieSecret.length < 32) {
      throw new Error('Cookie secret must be at least 32 characters long');
    }

    if (!config.security.jwtSecret || config.security.jwtSecret.length < 32) {
      throw new Error('JWT secret must be at least 32 characters long');
    }
  }

  // Validate secrets
  validateSecrets(secrets) {
    const required = ['database', 'redis', 'api'];
    
    required.forEach(section => {
      if (!secrets[section]) {
        throw new Error(`Missing required secrets section: ${section}`);
      }
    });
  }

  // Merge configuration with secrets
  mergeConfig(config, secrets) {
    return {
      ...config,
      database: {
        ...config.database,
        ...secrets.database
      },
      redis: {
        ...config.redis,
        ...secrets.redis
      },
      api: secrets.api
    };
  }

  // Generate secure secrets
  generateSecrets() {
    const secrets = {
      database: {
        password: crypto.randomBytes(32).toString('hex')
      },
      redis: {
        password: crypto.randomBytes(32).toString('hex')
      },
      api: {
        key: crypto.randomBytes(32).toString('hex')
      }
    };

    // Save secrets securely
    fs.writeFileSync(this.secretsPath, JSON.stringify(secrets, null, 2));
    
    return secrets;
  }
}

module.exports = SecureConfigLoader;
```

### 7. Complete Configuration Implementation

Here's a complete configuration implementation:

```javascript
// config/index.js
const path = require('path');
const dotenv = require('dotenv');
const Joi = require('joi');

// Load environment variables
dotenv.config();

// Configuration schema
const configSchema = Joi.object({
  app: Joi.object({
    name: Joi.string().required(),
    version: Joi.string().required(),
    port: Joi.number().port().required(),
    env: Joi.string().valid('development', 'production', 'test').required(),
    host: Joi.string().required()
  }),
  
  security: Joi.object({
    sessionSecret: Joi.string().min(32).required(),
    cookieSecret: Joi.string().min(32).required(),
    jwtSecret: Joi.string().min(32).required(),
    bcryptRounds: Joi.number().min(10).max(14).required(),
    rateLimitWindow: Joi.number().required(),
    rateLimitMax: Joi.number().required(),
    corsOrigins: Joi.array().items(Joi.string()).required()
  }),
  
  database: Joi.object({
    url: Joi.string().uri().required(),
    ssl: Joi.boolean().required(),
    pool: Joi.object({
      min: Joi.number().required(),
      max: Joi.number().required()
    }).required()
  }),
  
  redis: Joi.object({
    host: Joi.string().required(),
    port: Joi.number().port().required(),
    password: Joi.string().optional(),
    tls: Joi.boolean().required()
  }),
  
  logging: Joi.object({
    level: Joi.string().valid('error', 'warn', 'info', 'debug').required(),
    file: Joi.object({
      enabled: Joi.boolean().required(),
      path: Joi.string().required(),
      maxSize: Joi.number().required(),
      maxFiles: Joi.number().required()
    }).required()
  }),
  
  fileUpload: Joi.object({
    maxSize: Joi.number().required(),
    allowedTypes: Joi.array().items(Joi.string()).required(),
    storagePath: Joi.string().required()
  })
});

// Load configuration
const loadConfig = () => {
  const env = process.env.NODE_ENV || 'development';
  
  // Load environment-specific configuration
  const envConfigPath = path.join(__dirname, 'environments', `${env}.js`);
  const envConfig = require(envConfigPath);
  
  // Build configuration
  const config = {
    app: {
      name: process.env.APP_NAME || envConfig.app.name,
      version: process.env.APP_VERSION || envConfig.app.version,
      port: parseInt(process.env.PORT) || envConfig.app.port,
      env: env,
      host: process.env.HOST || envConfig.app.host
    },
    
    security: {
      sessionSecret: process.env.SESSION_SECRET,
      cookieSecret: process.env.COOKIE_SECRET,
      jwtSecret: process.env.JWT_SECRET,
      bcryptRounds: parseInt(process.env.BCRYPT_ROUNDS) || envConfig.security.bcryptRounds,
      rateLimitWindow: parseInt(process.env.RATE_LIMIT_WINDOW) || envConfig.security.rateLimitWindow,
      rateLimitMax: parseInt(process.env.RATE_LIMIT_MAX) || envConfig.security.rateLimitMax,
      corsOrigins: process.env.ALLOWED_ORIGINS?.split(',') || envConfig.security.corsOrigins
    },
    
    database: {
      url: process.env.DATABASE_URL,
      ssl: envConfig.database.ssl,
      pool: {
        min: parseInt(process.env.DB_POOL_MIN) || envConfig.database.pool.min,
        max: parseInt(process.env.DB_POOL_MAX) || envConfig.database.pool.max
      }
    },
    
    redis: {
      host: process.env.REDIS_HOST || envConfig.redis.host,
      port: parseInt(process.env.REDIS_PORT) || envConfig.redis.port,
      password: process.env.REDIS_PASSWORD || envConfig.redis.password,
      tls: envConfig.redis.tls
    },
    
    logging: {
      level: process.env.LOG_LEVEL || envConfig.logging.level,
      file: {
        enabled: process.env.LOG_FILE_ENABLED !== 'false' && envConfig.logging.file.enabled,
        path: process.env.LOG_FILE_PATH || envConfig.logging.file.path,
        maxSize: parseInt(process.env.LOG_FILE_MAX_SIZE) || envConfig.logging.file.maxSize,
        maxFiles: parseInt(process.env.LOG_FILE_MAX_FILES) || envConfig.logging.file.maxFiles
      }
    },
    
    fileUpload: {
      maxSize: parseInt(process.env.FILE_UPLOAD_MAX_SIZE) || envConfig.fileUpload.maxSize,
      allowedTypes: process.env.FILE_UPLOAD_ALLOWED_TYPES?.split(',') || envConfig.fileUpload.allowedTypes,
      storagePath: process.env.FILE_UPLOAD_STORAGE_PATH || envConfig.fileUpload.storagePath
    }
  };

  // Validate configuration
  const { error, value } = configSchema.validate(config, { abortEarly: false });
  
  if (error) {
    const errorMessages = error.details.map(detail => detail.message);
    throw new Error(`Configuration validation failed: ${errorMessages.join(', ')}`);
  }

  return value;
};

module.exports = loadConfig();
```

---

## 🔍 Testing Your Configuration

Test your configuration implementation:

1. **Environment Validation Test:**
   ```bash
   # Test with missing required variables
   unset SESSION_SECRET
   node -e "require('./config')"
   ```

2. **Configuration Loading Test:**
   ```bash
   # Test configuration loading
   NODE_ENV=development node -e "console.log(require('./config'))"
   ```

3. **Secret Generation Test:**
   ```bash
   # Test secret generation
   node -e "const loader = require('./utils/config-loader'); const loader = new loader(); console.log(loader.generateSecrets())"
   ```

---

## ⚠️ Common Pitfalls

1. **Hardcoded Secrets:** Never hardcode secrets in code
2. **Missing Validation:** Always validate environment variables
3. **Insecure Storage:** Store secrets securely, not in version control
4. **Overly Permissive Configuration:** Use least privilege principle
5. **Missing Environment-Specific Configs:** Configure for each environment
6. **Insecure Defaults:** Use secure defaults for all configurations

---

## 🔗 Additional Resources

* [Node.js Environment Variables](https://nodejs.org/api/process.html#processenv)
* [dotenv Documentation](https://github.com/motdotla/dotenv)
* [Joi Validation](https://joi.dev/)
* [12-Factor App Configuration](https://12factor.net/config)

---

## 📋 Checklist

- [ ] Environment variables validation implemented
- [ ] Configuration schema defined
- [ ] Environment-specific configurations created
- [ ] Secure secrets management implemented
- [ ] Configuration validation middleware
- [ ] Environment file templates created
- [ ] Configuration loading utilities
- [ ] Secure defaults configured
- [ ] Configuration testing implemented
- [ ] Documentation updated

---

© 2025 Cyberpedia. All Rights Reserved.
