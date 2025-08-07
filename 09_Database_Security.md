# Database Security: Securing Your Data Layer

Welcome to the database security guide for Node.js Express applications. This section covers securing database connections, implementing proper authentication, and protecting against database-specific attacks.

---

## 🛡️ Overview

Database security is critical for protecting sensitive data and preventing unauthorized access. This guide provides comprehensive practices for securing database connections, implementing proper authentication, and protecting against database-specific attacks.

---

## 📦 Required Dependencies

Install the following packages:

```bash
npm install pg mysql2 mongodb redis sequelize mongoose
npm install --save-dev @types/pg @types/mysql2
```

---

## 🔧 Implementation

### 1. Database Connection Security

Implement secure database connections:

```javascript
// config/database.js
const { Pool } = require('pg');
const mysql = require('mysql2/promise');
const { MongoClient } = require('mongodb');
const redis = require('redis');

class DatabaseManager {
  constructor() {
    this.connections = new Map();
  }

  // PostgreSQL connection
  async createPostgresConnection() {
    const pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
      max: 20, // Maximum number of clients in the pool
      idleTimeoutMillis: 30000, // Close idle clients after 30 seconds
      connectionTimeoutMillis: 2000, // Return an error after 2 seconds if connection could not be established
      maxUses: 7500, // Close (and replace) a connection after it has been used 7500 times
      user: process.env.DB_USER,
      password: process.env.DB_PASSWORD,
      host: process.env.DB_HOST,
      port: process.env.DB_PORT,
      database: process.env.DB_NAME
    });

    // Test connection
    try {
      const client = await pool.connect();
      await client.query('SELECT NOW()');
      client.release();
      console.log('PostgreSQL connection established');
    } catch (error) {
      console.error('PostgreSQL connection failed:', error);
      throw error;
    }

    return pool;
  }

  // MySQL connection
  async createMySQLConnection() {
    const connection = await mysql.createConnection({
      host: process.env.DB_HOST,
      user: process.env.DB_USER,
      password: process.env.DB_PASSWORD,
      database: process.env.DB_NAME,
      port: process.env.DB_PORT,
      ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
      connectTimeout: 60000,
      acquireTimeout: 60000,
      timeout: 60000,
      reconnect: true,
      charset: 'utf8mb4'
    });

    // Test connection
    try {
      await connection.execute('SELECT 1');
      console.log('MySQL connection established');
    } catch (error) {
      console.error('MySQL connection failed:', error);
      throw error;
    }

    return connection;
  }

  // MongoDB connection
  async createMongoConnection() {
    const client = new MongoClient(process.env.MONGODB_URI, {
      useNewUrlParser: true,
      useUnifiedTopology: true,
      maxPoolSize: 10,
      serverSelectionTimeoutMS: 5000,
      socketTimeoutMS: 45000,
      ssl: process.env.NODE_ENV === 'production',
      sslValidate: process.env.NODE_ENV === 'production',
      authSource: 'admin',
      auth: {
        username: process.env.MONGODB_USER,
        password: process.env.MONGODB_PASSWORD
      }
    });

    try {
      await client.connect();
      await client.db('admin').command({ ping: 1 });
      console.log('MongoDB connection established');
    } catch (error) {
      console.error('MongoDB connection failed:', error);
      throw error;
    }

    return client;
  }

  // Redis connection
  async createRedisConnection() {
    const client = redis.createClient({
      host: process.env.REDIS_HOST,
      port: process.env.REDIS_PORT,
      password: process.env.REDIS_PASSWORD,
      tls: process.env.NODE_ENV === 'production' ? {} : undefined,
      retry_strategy: (options) => {
        if (options.error && options.error.code === 'ECONNREFUSED') {
          return new Error('The server refused the connection');
        }
        if (options.total_retry_time > 1000 * 60 * 60) {
          return new Error('Retry time exhausted');
        }
        if (options.attempt > 10) {
          return undefined;
        }
        return Math.min(options.attempt * 100, 3000);
      }
    });

    client.on('error', (err) => {
      console.error('Redis connection error:', err);
    });

    client.on('connect', () => {
      console.log('Redis connection established');
    });

    await client.connect();
    return client;
  }
}

module.exports = DatabaseManager;
```

### 2. SQL Injection Prevention

Implement comprehensive SQL injection prevention:

```javascript
// utils/sql-injection-prevention.js
const { Pool } = require('pg');

class SecureDatabase {
  constructor(pool) {
    this.pool = pool;
  }

  // Parameterized query execution
  async executeQuery(text, params = []) {
    try {
      // Validate parameters
      this.validateParameters(params);
      
      // Execute parameterized query
      const result = await this.pool.query(text, params);
      return result;
    } catch (error) {
      console.error('Database query error:', error);
      throw new Error('Database operation failed');
    }
  }

  // Validate parameters for SQL injection
  validateParameters(params) {
    if (!Array.isArray(params)) {
      throw new Error('Parameters must be an array');
    }

    params.forEach((param, index) => {
      if (typeof param === 'string') {
        // Check for SQL injection patterns
        const sqlPatterns = [
          /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b)/i,
          /(\b(or|and)\b\s+\d+\s*[=<>])/i,
          /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*\(/i,
          /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*--)/i,
          /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*\/\*)/i,
          /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*#)/i
        ];

        for (const pattern of sqlPatterns) {
          if (pattern.test(param)) {
            throw new Error(`Potential SQL injection detected in parameter ${index}`);
          }
        }
      }
    });
  }

  // Safe user queries
  async getUserById(id) {
    const query = 'SELECT id, username, email, created_at FROM users WHERE id = $1';
    const result = await this.executeQuery(query, [id]);
    return result.rows[0];
  }

  async createUser(username, email, passwordHash) {
    const query = 'INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING id, username, email';
    const result = await this.executeQuery(query, [username, email, passwordHash]);
    return result.rows[0];
  }

  async updateUser(id, updates) {
    const validFields = ['username', 'email'];
    const setClause = [];
    const values = [];
    let paramCount = 1;

    Object.entries(updates).forEach(([key, value]) => {
      if (validFields.includes(key)) {
        setClause.push(`${key} = $${paramCount}`);
        values.push(value);
        paramCount++;
      }
    });

    if (setClause.length === 0) {
      throw new Error('No valid fields to update');
    }

    values.push(id);
    const query = `UPDATE users SET ${setClause.join(', ')} WHERE id = $${paramCount} RETURNING id, username, email`;
    const result = await this.executeQuery(query, values);
    return result.rows[0];
  }

  async deleteUser(id) {
    const query = 'DELETE FROM users WHERE id = $1 RETURNING id';
    const result = await this.executeQuery(query, [id]);
    return result.rows[0];
  }
}

module.exports = SecureDatabase;
```

### 3. NoSQL Injection Prevention

Implement NoSQL injection prevention for MongoDB:

```javascript
// utils/nosql-injection-prevention.js
const { MongoClient } = require('mongodb');

class SecureMongoDB {
  constructor(client) {
    this.client = client;
    this.db = client.db(process.env.MONGODB_DATABASE);
  }

  // Sanitize input for MongoDB
  sanitizeInput(input) {
    if (typeof input === 'string') {
      // Remove MongoDB operators
      return input.replace(/\$[a-zA-Z]+/g, '');
    }
    return input;
  }

  // Safe user queries
  async getUserById(id) {
    const sanitizedId = this.sanitizeInput(id);
    const collection = this.db.collection('users');
    
    try {
      const user = await collection.findOne(
        { _id: sanitizedId },
        { projection: { password: 0 } } // Exclude password
      );
      return user;
    } catch (error) {
      console.error('MongoDB query error:', error);
      throw new Error('Database operation failed');
    }
  }

  async createUser(userData) {
    const collection = this.db.collection('users');
    
    // Sanitize user data
    const sanitizedData = {
      username: this.sanitizeInput(userData.username),
      email: this.sanitizeInput(userData.email),
      password: userData.password, // Already hashed
      created_at: new Date()
    };

    try {
      const result = await collection.insertOne(sanitizedData);
      return { id: result.insertedId, ...sanitizedData };
    } catch (error) {
      console.error('MongoDB insert error:', error);
      throw new Error('Database operation failed');
    }
  }

  async updateUser(id, updates) {
    const collection = this.db.collection('users');
    
    // Sanitize updates
    const sanitizedUpdates = {};
    const validFields = ['username', 'email'];
    
    Object.entries(updates).forEach(([key, value]) => {
      if (validFields.includes(key)) {
        sanitizedUpdates[key] = this.sanitizeInput(value);
      }
    });

    try {
      const result = await collection.updateOne(
        { _id: id },
        { $set: sanitizedUpdates }
      );
      return result;
    } catch (error) {
      console.error('MongoDB update error:', error);
      throw new Error('Database operation failed');
    }
  }

  async deleteUser(id) {
    const collection = this.db.collection('users');
    
    try {
      const result = await collection.deleteOne({ _id: id });
      return result;
    } catch (error) {
      console.error('MongoDB delete error:', error);
      throw new Error('Database operation failed');
    }
  }
}

module.exports = SecureMongoDB;
```

### 4. Database Connection Pooling

Implement secure connection pooling:

```javascript
// config/connection-pool.js
const { Pool } = require('pg');

class ConnectionPool {
  constructor() {
    this.pool = null;
  }

  // Initialize connection pool
  initializePool() {
    this.pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
      max: 20, // Maximum number of clients
      idleTimeoutMillis: 30000, // Close idle clients after 30 seconds
      connectionTimeoutMillis: 2000, // Return an error after 2 seconds
      maxUses: 7500, // Close connection after 7500 uses
      application_name: 'secure-nodejs-app'
    });

    // Handle pool errors
    this.pool.on('error', (err, client) => {
      console.error('Unexpected error on idle client', err);
    });

    return this.pool;
  }

  // Get connection from pool
  async getConnection() {
    if (!this.pool) {
      this.initializePool();
    }

    try {
      const client = await this.pool.connect();
      return client;
    } catch (error) {
      console.error('Failed to get connection from pool:', error);
      throw error;
    }
  }

  // Execute query with connection from pool
  async executeQuery(text, params = []) {
    const client = await this.getConnection();
    
    try {
      const result = await client.query(text, params);
      return result;
    } finally {
      client.release();
    }
  }

  // Close pool
  async closePool() {
    if (this.pool) {
      await this.pool.end();
      this.pool = null;
    }
  }
}

module.exports = ConnectionPool;
```

### 5. Database Encryption

Implement database encryption:

```javascript
// utils/database-encryption.js
const crypto = require('crypto');

class DatabaseEncryption {
  constructor(encryptionKey) {
    this.algorithm = 'aes-256-gcm';
    this.key = crypto.scryptSync(encryptionKey, 'salt', 32);
  }

  // Encrypt sensitive data
  encrypt(text) {
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipher(this.algorithm, this.key);
    
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    
    const authTag = cipher.getAuthTag();
    
    return {
      encrypted,
      iv: iv.toString('hex'),
      authTag: authTag.toString('hex')
    };
  }

  // Decrypt sensitive data
  decrypt(encryptedData) {
    const decipher = crypto.createDecipher(this.algorithm, this.key);
    decipher.setAuthTag(Buffer.from(encryptedData.authTag, 'hex'));
    
    let decrypted = decipher.update(encryptedData.encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    
    return decrypted;
  }

  // Encrypt user data
  encryptUserData(userData) {
    const sensitiveFields = ['ssn', 'credit_card', 'phone'];
    const encryptedData = { ...userData };

    sensitiveFields.forEach(field => {
      if (userData[field]) {
        const encrypted = this.encrypt(userData[field]);
        encryptedData[field] = JSON.stringify(encrypted);
      }
    });

    return encryptedData;
  }

  // Decrypt user data
  decryptUserData(userData) {
    const sensitiveFields = ['ssn', 'credit_card', 'phone'];
    const decryptedData = { ...userData };

    sensitiveFields.forEach(field => {
      if (userData[field]) {
        try {
          const encrypted = JSON.parse(userData[field]);
          decryptedData[field] = this.decrypt(encrypted);
        } catch (error) {
          console.error(`Failed to decrypt ${field}:`, error);
        }
      }
    });

    return decryptedData;
  }
}

module.exports = DatabaseEncryption;
```

### 6. Database Backup and Recovery

Implement secure database backup and recovery:

```javascript
// utils/database-backup.js
const { exec } = require('child_process');
const { promisify } = require('util');
const fs = require('fs-extra');
const path = require('path');

const execAsync = promisify(exec);

class DatabaseBackup {
  constructor() {
    this.backupDir = path.join(process.cwd(), 'backups');
    this.ensureBackupDir();
  }

  // Ensure backup directory exists
  async ensureBackupDir() {
    await fs.ensureDir(this.backupDir);
  }

  // PostgreSQL backup
  async backupPostgreSQL() {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const filename = `postgres-backup-${timestamp}.sql`;
    const filepath = path.join(this.backupDir, filename);

    const command = `PGPASSWORD="${process.env.DB_PASSWORD}" pg_dump -h ${process.env.DB_HOST} -U ${process.env.DB_USER} -d ${process.env.DB_NAME} -f ${filepath}`;

    try {
      await execAsync(command);
      console.log(`PostgreSQL backup created: ${filename}`);
      return filepath;
    } catch (error) {
      console.error('PostgreSQL backup failed:', error);
      throw error;
    }
  }

  // MySQL backup
  async backupMySQL() {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const filename = `mysql-backup-${timestamp}.sql`;
    const filepath = path.join(this.backupDir, filename);

    const command = `mysqldump -h ${process.env.DB_HOST} -u ${process.env.DB_USER} -p${process.env.DB_PASSWORD} ${process.env.DB_NAME} > ${filepath}`;

    try {
      await execAsync(command);
      console.log(`MySQL backup created: ${filename}`);
      return filepath;
    } catch (error) {
      console.error('MySQL backup failed:', error);
      throw error;
    }
  }

  // MongoDB backup
  async backupMongoDB() {
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    const filename = `mongodb-backup-${timestamp}`;
    const filepath = path.join(this.backupDir, filename);

    const command = `mongodump --uri="${process.env.MONGODB_URI}" --out=${filepath}`;

    try {
      await execAsync(command);
      console.log(`MongoDB backup created: ${filename}`);
      return filepath;
    } catch (error) {
      console.error('MongoDB backup failed:', error);
      throw error;
    }
  }

  // Clean old backups
  async cleanOldBackups(keepDays = 30) {
    const files = await fs.readdir(this.backupDir);
    const now = new Date();
    const cutoff = new Date(now.getTime() - (keepDays * 24 * 60 * 60 * 1000));

    for (const file of files) {
      const filepath = path.join(this.backupDir, file);
      const stats = await fs.stat(filepath);
      
      if (stats.mtime < cutoff) {
        await fs.remove(filepath);
        console.log(`Removed old backup: ${file}`);
      }
    }
  }
}

module.exports = DatabaseBackup;
```

### 7. Complete Database Security Implementation

Here's a complete database security implementation:

```javascript
// config/database-security.js
const { Pool } = require('pg');
const { MongoClient } = require('mongodb');
const redis = require('redis');
const crypto = require('crypto');

class DatabaseSecurity {
  constructor() {
    this.postgresPool = null;
    this.mongoClient = null;
    this.redisClient = null;
    this.encryption = null;
  }

  // Initialize all database connections
  async initialize() {
    try {
      // Initialize PostgreSQL
      if (process.env.DATABASE_URL) {
        this.postgresPool = await this.initializePostgreSQL();
      }

      // Initialize MongoDB
      if (process.env.MONGODB_URI) {
        this.mongoClient = await this.initializeMongoDB();
      }

      // Initialize Redis
      if (process.env.REDIS_HOST) {
        this.redisClient = await this.initializeRedis();
      }

      // Initialize encryption
      if (process.env.ENCRYPTION_KEY) {
        this.encryption = new (require('../utils/database-encryption'))(process.env.ENCRYPTION_KEY);
      }

      console.log('Database security initialized successfully');
    } catch (error) {
      console.error('Database security initialization failed:', error);
      throw error;
    }
  }

  // Initialize PostgreSQL with security
  async initializePostgreSQL() {
    const pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
      max: 20,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 2000,
      maxUses: 7500,
      application_name: 'secure-nodejs-app'
    });

    // Test connection
    const client = await pool.connect();
    await client.query('SELECT NOW()');
    client.release();

    return pool;
  }

  // Initialize MongoDB with security
  async initializeMongoDB() {
    const client = new MongoClient(process.env.MONGODB_URI, {
      useNewUrlParser: true,
      useUnifiedTopology: true,
      maxPoolSize: 10,
      serverSelectionTimeoutMS: 5000,
      socketTimeoutMS: 45000,
      ssl: process.env.NODE_ENV === 'production',
      sslValidate: process.env.NODE_ENV === 'production'
    });

    await client.connect();
    await client.db('admin').command({ ping: 1 });

    return client;
  }

  // Initialize Redis with security
  async initializeRedis() {
    const client = redis.createClient({
      host: process.env.REDIS_HOST,
      port: process.env.REDIS_PORT,
      password: process.env.REDIS_PASSWORD,
      tls: process.env.NODE_ENV === 'production' ? {} : undefined
    });

    await client.connect();
    return client;
  }

  // Secure query execution
  async executeSecureQuery(text, params = []) {
    if (!this.postgresPool) {
      throw new Error('PostgreSQL not initialized');
    }

    // Validate parameters
    this.validateParameters(params);

    const client = await this.postgresPool.connect();
    
    try {
      const result = await client.query(text, params);
      return result;
    } finally {
      client.release();
    }
  }

  // Validate parameters for SQL injection
  validateParameters(params) {
    if (!Array.isArray(params)) {
      throw new Error('Parameters must be an array');
    }

    params.forEach((param, index) => {
      if (typeof param === 'string') {
        const sqlPatterns = [
          /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b)/i,
          /(\b(or|and)\b\s+\d+\s*[=<>])/i,
          /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*\(/i,
          /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*--)/i,
          /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*\/\*)/i,
          /(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|script)\b\s*#)/i
        ];

        for (const pattern of sqlPatterns) {
          if (pattern.test(param)) {
            throw new Error(`Potential SQL injection detected in parameter ${index}`);
          }
        }
      }
    });
  }

  // Close all connections
  async close() {
    if (this.postgresPool) {
      await this.postgresPool.end();
    }

    if (this.mongoClient) {
      await this.mongoClient.close();
    }

    if (this.redisClient) {
      await this.redisClient.quit();
    }
  }
}

module.exports = DatabaseSecurity;
```

---

## 🔍 Testing Your Database Security

Test your database security implementation:

1. **SQL Injection Test:**
   ```bash
   # Test with malicious input
   curl -X POST http://localhost:3000/users \
        -H "Content-Type: application/json" \
        -d '{"username":"admin\"; DROP TABLE users; --"}'
   ```

2. **Connection Security Test:**
   ```bash
   # Test database connection
   node -e "const db = require('./config/database-security'); db.initialize().then(() => console.log('Connection successful')).catch(console.error)"
   ```

3. **Encryption Test:**
   ```bash
   # Test data encryption
   node -e "const encryption = require('./utils/database-encryption'); const enc = new encryption('test-key'); const encrypted = enc.encrypt('sensitive-data'); console.log(encrypted);"
   ```

---

## ⚠️ Common Pitfalls

1. **SQL Injection:** Always use parameterized queries
2. **Insecure Connections:** Use SSL/TLS in production
3. **Weak Authentication:** Use strong passwords and proper authentication
4. **Missing Encryption:** Encrypt sensitive data at rest
5. **Poor Connection Management:** Implement proper connection pooling
6. **Insecure Defaults:** Change default database configurations

---

## 🔗 Additional Resources

* [PostgreSQL Security](https://www.postgresql.org/docs/current/security.html)
* [MongoDB Security](https://docs.mongodb.com/manual/security/)
* [Redis Security](https://redis.io/topics/security)
* [OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

---

## 📋 Checklist

- [ ] Secure database connections implemented
- [ ] SQL injection prevention implemented
- [ ] NoSQL injection prevention implemented
- [ ] Connection pooling configured
- [ ] Database encryption implemented
- [ ] Backup and recovery procedures
- [ ] Database access controls
- [ ] Connection monitoring
- [ ] Security testing implemented
- [ ] Documentation updated

---

© 2025 Cyberpedia. All Rights Reserved.
