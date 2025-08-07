# Secure File Uploads: Handling User-Uploaded Content Safely

Welcome to the secure file uploads guide for Node.js Express applications. This section covers implementing secure file upload handling, validation, and storage practices.

---

## 🛡️ Overview

File uploads are a common attack vector for web applications. Malicious files can contain viruses, execute code, or consume server resources. This guide provides comprehensive security measures for handling file uploads safely.

---

## 📦 Required Dependencies

Install the following packages:

```bash
npm install multer sharp file-type path crypto fs-extra
```

---

## 🔧 Implementation

### 1. Basic File Upload Configuration

Implement secure file upload with Multer:

```javascript
const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs-extra');
const crypto = require('crypto');

const app = express();

// Configure multer for secure file uploads
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const uploadDir = path.join(__dirname, 'uploads');
    fs.ensureDirSync(uploadDir);
    cb(null, uploadDir);
  },
  filename: (req, file, cb) => {
    // Generate random filename to prevent path traversal
    const randomName = crypto.randomBytes(16).toString('hex');
    const ext = path.extname(file.originalname);
    cb(null, `${randomName}${ext}`);
  }
});

// File filter for security
const fileFilter = (req, file, cb) => {
  // Define allowed file types
  const allowedTypes = [
    'image/jpeg',
    'image/png',
    'image/gif',
    'application/pdf',
    'text/plain'
  ];
  
  if (allowedTypes.includes(file.mimetype)) {
    cb(null, true);
  } else {
    cb(new Error('Invalid file type'), false);
  }
};

// Configure multer with security options
const upload = multer({
  storage: storage,
  fileFilter: fileFilter,
  limits: {
    fileSize: 5 * 1024 * 1024, // 5MB limit
    files: 1 // Only one file per request
  }
});
```

### 2. File Type Validation

Implement comprehensive file type validation:

```javascript
const FileType = require('file-type');

// Enhanced file type validation
const validateFileType = async (req, res, next) => {
  if (!req.file) {
    return res.status(400).json({ error: 'No file uploaded' });
  }
  
  try {
    // Read file buffer
    const buffer = req.file.buffer || await fs.readFile(req.file.path);
    
    // Check file type using magic numbers
    const fileType = await FileType.fromBuffer(buffer);
    
    if (!fileType) {
      return res.status(400).json({ error: 'Unable to determine file type' });
    }
    
    // Define allowed MIME types and extensions
    const allowedTypes = {
      'image/jpeg': ['.jpg', '.jpeg'],
      'image/png': ['.png'],
      'image/gif': ['.gif'],
      'application/pdf': ['.pdf'],
      'text/plain': ['.txt']
    };
    
    const allowedExtensions = allowedTypes[fileType.mime];
    
    if (!allowedExtensions) {
      return res.status(400).json({ error: 'File type not allowed' });
    }
    
    // Check if file extension matches MIME type
    const fileExtension = path.extname(req.file.originalname).toLowerCase();
    if (!allowedExtensions.includes(fileExtension)) {
      return res.status(400).json({ error: 'File extension does not match file type' });
    }
    
    // Store validated file type
    req.file.validatedType = fileType.mime;
    next();
  } catch (error) {
    return res.status(400).json({ error: 'File validation failed' });
  }
};
```

### 3. File Content Validation

Implement content-based validation:

```javascript
const sharp = require('sharp');

// Image content validation
const validateImageContent = async (req, res, next) => {
  if (!req.file || !req.file.validatedType.startsWith('image/')) {
    return next();
  }
  
  try {
    const imagePath = req.file.path;
    
    // Validate image using Sharp
    const image = sharp(imagePath);
    const metadata = await image.metadata();
    
    // Check image dimensions
    if (metadata.width > 5000 || metadata.height > 5000) {
      return res.status(400).json({ error: 'Image dimensions too large' });
    }
    
    // Check file size after processing
    const stats = await fs.stat(imagePath);
    if (stats.size > 5 * 1024 * 1024) { // 5MB
      return res.status(400).json({ error: 'File size too large' });
    }
    
    // Store image metadata
    req.file.imageMetadata = metadata;
    next();
  } catch (error) {
    return res.status(400).json({ error: 'Invalid image file' });
  }
};

// PDF content validation
const validatePDFContent = async (req, res, next) => {
  if (!req.file || req.file.validatedType !== 'application/pdf') {
    return next();
  }
  
  try {
    const pdfPath = req.file.path;
    const buffer = await fs.readFile(pdfPath);
    
    // Check PDF header
    const header = buffer.toString('ascii', 0, 4);
    if (header !== '%PDF') {
      return res.status(400).json({ error: 'Invalid PDF file' });
    }
    
    // Check for embedded JavaScript (optional)
    const content = buffer.toString('ascii');
    if (content.includes('/JS') || content.includes('/JavaScript')) {
      return res.status(400).json({ error: 'PDF contains embedded JavaScript' });
    }
    
    next();
  } catch (error) {
    return res.status(400).json({ error: 'PDF validation failed' });
  }
};
```

### 4. Secure File Storage

Implement secure file storage practices:

```javascript
const path = require('path');
const fs = require('fs-extra');

// Secure file storage configuration
const secureStorage = {
  // Generate secure file path
  generateSecurePath: (filename, userId) => {
    const timestamp = Date.now();
    const hash = crypto.createHash('sha256')
      .update(`${userId}${timestamp}${filename}`)
      .digest('hex');
    
    const year = new Date().getFullYear();
    const month = String(new Date().getMonth() + 1).padStart(2, '0');
    
    return path.join('uploads', String(year), month, hash);
  },
  
  // Create secure directory structure
  createSecureDirectory: async (filePath) => {
    const dir = path.dirname(filePath);
    await fs.ensureDir(dir);
    return dir;
  },
  
  // Move file to secure location
  moveToSecureLocation: async (tempPath, securePath) => {
    await fs.move(tempPath, securePath);
    return securePath;
  },
  
  // Clean up temporary files
  cleanupTempFile: async (tempPath) => {
    try {
      await fs.remove(tempPath);
    } catch (error) {
      console.error('Failed to cleanup temp file:', error);
    }
  }
};

// Enhanced upload middleware
const secureUpload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => {
      const tempDir = path.join(__dirname, 'temp');
      fs.ensureDirSync(tempDir);
      cb(null, tempDir);
    },
    filename: (req, file, cb) => {
      const randomName = crypto.randomBytes(16).toString('hex');
      const ext = path.extname(file.originalname);
      cb(null, `${randomName}${ext}`);
    }
  }),
  fileFilter: fileFilter,
  limits: {
    fileSize: 5 * 1024 * 1024,
    files: 1
  }
});
```

### 5. File Processing and Sanitization

Implement file processing and sanitization:

```javascript
// Image processing and sanitization
const processImage = async (req, res, next) => {
  if (!req.file || !req.file.validatedType.startsWith('image/')) {
    return next();
  }
  
  try {
    const imagePath = req.file.path;
    const processedPath = imagePath.replace(/\.[^/.]+$/, '_processed.jpg');
    
    // Process image with Sharp
    await sharp(imagePath)
      .resize(800, 600, { fit: 'inside', withoutEnlargement: true })
      .jpeg({ quality: 80, progressive: true })
      .toFile(processedPath);
    
    // Remove original file
    await fs.remove(imagePath);
    
    // Update file path
    req.file.path = processedPath;
    req.file.filename = path.basename(processedPath);
    
    next();
  } catch (error) {
    return res.status(500).json({ error: 'Image processing failed' });
  }
};

// File sanitization
const sanitizeFile = async (req, res, next) => {
  if (!req.file) {
    return next();
  }
  
  try {
    const filePath = req.file.path;
    const buffer = await fs.readFile(filePath);
    
    // Remove potentially dangerous content
    let sanitizedBuffer = buffer;
    
    // For images, ensure they're properly formatted
    if (req.file.validatedType.startsWith('image/')) {
      const image = sharp(buffer);
      sanitizedBuffer = await image.jpeg({ quality: 80 }).toBuffer();
    }
    
    // For text files, remove script tags
    if (req.file.validatedType === 'text/plain') {
      const content = buffer.toString('utf8');
      const sanitizedContent = content
        .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '')
        .replace(/javascript:/gi, '')
        .replace(/on\w+\s*=/gi, '');
      sanitizedBuffer = Buffer.from(sanitizedContent, 'utf8');
    }
    
    // Write sanitized content back
    await fs.writeFile(filePath, sanitizedBuffer);
    
    next();
  } catch (error) {
    return res.status(500).json({ error: 'File sanitization failed' });
  }
};
```

### 6. Virus Scanning Integration

Implement virus scanning (example with ClamAV):

```javascript
const NodeClam = require('clamscan');

// Configure ClamAV scanner
const ClamScan = new NodeClam().init({
  removeInfected: true,
  quarantineInfected: false,
  scanLog: null,
  debugMode: false,
  fileList: null,
  scanTimeout: 60000,
  scanRecursively: true,
  clamscan: {
    path: '/usr/bin/clamscan',
    db: null,
    scanArchives: true,
    active: true
  },
  preference: 'clamscan'
});

// Virus scanning middleware
const scanForViruses = async (req, res, next) => {
  if (!req.file) {
    return next();
  }
  
  try {
    const {isInfected, viruses} = await ClamScan.isInfected(req.file.path);
    
    if (isInfected) {
      // Remove infected file
      await fs.remove(req.file.path);
      return res.status(400).json({ 
        error: 'File contains malware',
        viruses: viruses
      });
    }
    
    next();
  } catch (error) {
    console.error('Virus scan failed:', error);
    // Continue without virus scanning if it fails
    next();
  }
};
```

### 7. Complete File Upload Implementation

Here's a complete secure file upload implementation:

```javascript
const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs-extra');
const crypto = require('crypto');
const FileType = require('file-type');
const sharp = require('sharp');

const app = express();

// File upload configuration
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const tempDir = path.join(__dirname, 'temp');
    fs.ensureDirSync(tempDir);
    cb(null, tempDir);
  },
  filename: (req, file, cb) => {
    const randomName = crypto.randomBytes(16).toString('hex');
    const ext = path.extname(file.originalname);
    cb(null, `${randomName}${ext}`);
  }
});

const fileFilter = (req, file, cb) => {
  const allowedTypes = [
    'image/jpeg',
    'image/png',
    'image/gif',
    'application/pdf',
    'text/plain'
  ];
  
  if (allowedTypes.includes(file.mimetype)) {
    cb(null, true);
  } else {
    cb(new Error('Invalid file type'), false);
  }
};

const upload = multer({
  storage: storage,
  fileFilter: fileFilter,
  limits: {
    fileSize: 5 * 1024 * 1024,
    files: 1
  }
});

// File upload route with all security measures
app.post('/upload', 
  upload.single('file'),
  validateFileType,
  validateImageContent,
  validatePDFContent,
  scanForViruses,
  processImage,
  sanitizeFile,
  async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
      }
      
      // Generate secure path
      const userId = req.user?.id || 'anonymous';
      const securePath = secureStorage.generateSecurePath(req.file.filename, userId);
      const fullSecurePath = path.join(__dirname, securePath);
      
      // Create secure directory
      await secureStorage.createSecureDirectory(fullSecurePath);
      
      // Move file to secure location
      const finalPath = await secureStorage.moveToSecureLocation(req.file.path, fullSecurePath);
      
      // Store file information in database (implement your own logic)
      const fileInfo = {
        id: crypto.randomBytes(16).toString('hex'),
        originalName: req.file.originalname,
        filename: req.file.filename,
        path: securePath,
        size: req.file.size,
        mimeType: req.file.validatedType,
        uploadedBy: userId,
        uploadedAt: new Date()
      };
      
      res.json({
        message: 'File uploaded successfully',
        file: fileInfo
      });
    } catch (error) {
      // Cleanup on error
      if (req.file) {
        await secureStorage.cleanupTempFile(req.file.path);
      }
      res.status(500).json({ error: 'File upload failed' });
    }
  }
);

// File download route with access control
app.get('/files/:fileId', async (req, res) => {
  try {
    const { fileId } = req.params;
    
    // Retrieve file information from database (implement your own logic)
    const fileInfo = await getFileInfo(fileId);
    
    if (!fileInfo) {
      return res.status(404).json({ error: 'File not found' });
    }
    
    // Check access permissions
    if (fileInfo.uploadedBy !== req.user?.id && req.user?.role !== 'admin') {
      return res.status(403).json({ error: 'Access denied' });
    }
    
    const filePath = path.join(__dirname, fileInfo.path);
    
    if (!await fs.pathExists(filePath)) {
      return res.status(404).json({ error: 'File not found' });
    }
    
    res.download(filePath, fileInfo.originalName);
  } catch (error) {
    res.status(500).json({ error: 'File download failed' });
  }
});
```

---

## 🔍 Testing Your File Upload Implementation

Test your file upload implementation:

1. **Valid File Upload Test:**
   ```bash
   curl -X POST http://localhost:3000/upload \
        -F "file=@test-image.jpg" \
        -H "Authorization: Bearer YOUR_TOKEN"
   ```

2. **Invalid File Type Test:**
   ```bash
   curl -X POST http://localhost:3000/upload \
        -F "file=@malicious.exe" \
        -H "Authorization: Bearer YOUR_TOKEN"
   ```

3. **Large File Test:**
   ```bash
   # Create a large file
   dd if=/dev/zero of=large-file.dat bs=1M count=10
   curl -X POST http://localhost:3000/upload \
        -F "file=@large-file.dat" \
        -H "Authorization: Bearer YOUR_TOKEN"
   ```

---

## ⚠️ Common Pitfalls

1. **Missing File Type Validation:** Always validate file types using magic numbers
2. **Insecure File Names:** Use random filenames to prevent path traversal
3. **Missing Size Limits:** Implement file size limits to prevent DoS attacks
4. **Insecure Storage:** Store files outside web root and implement access controls
5. **Missing Virus Scanning:** Implement virus scanning for uploaded files
6. **Incomplete Cleanup:** Always clean up temporary files
7. **Missing Access Controls:** Implement proper access controls for file downloads

---

## 🔗 Additional Resources

* [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
* [Multer Documentation](https://github.com/expressjs/multer)
* [Sharp Documentation](https://sharp.pixelplumbing.com/)
* [File-Type Documentation](https://github.com/sindresorhus/file-type)

---

## 📋 Checklist

- [ ] File type validation implemented
- [ ] File size limits configured
- [ ] Secure file naming implemented
- [ ] File content validation implemented
- [ ] Virus scanning integrated
- [ ] File processing and sanitization implemented
- [ ] Secure storage configuration
- [ ] Access controls implemented
- [ ] Temporary file cleanup implemented
- [ ] Error handling secured

---

© 2025 Cyberpedia. All Rights Reserved.
