require('dotenv').config();
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const fs = require('fs').promises;
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-this';
const DATABASE_FILE = path.join(__dirname, 'database.json');

// Security middleware
app.use(cors({
    origin: process.env.FRONTEND_URL || 'https://your-frontend-server.com',
    credentials: true
}));

app.use(express.json());

// Rate limiting middleware
const rateLimit = new Map();
app.use((req, res, next) => {
    const ip = req.ip;
    const now = Date.now();
    const windowMs = 15 * 60 * 1000; // 15 minutes
    const maxAttempts = 5;

    if (!rateLimit.has(ip)) {
        rateLimit.set(ip, { attempts: 0, firstAttempt: now });
    }

    const userAttempts = rateLimit.get(ip);
    
    if (now - userAttempts.firstAttempt > windowMs) {
        rateLimit.delete(ip);
        next();
    } else if (userAttempts.attempts >= maxAttempts) {
        return res.status(429).json({ 
            success: false, 
            message: 'Too many attempts. Please try again later.' 
        });
    } else {
        userAttempts.attempts++;
        next();
    }
});

// Load database
async function loadDatabase() {
    try {
        const data = await fs.readFile(DATABASE_FILE, 'utf8');
        return JSON.parse(data);
    } catch (error) {
        // Create default database if doesn't exist
        const defaultDB = {
            companies: [],
            documents: []
        };
        await fs.writeFile(DATABASE_FILE, JSON.stringify(defaultDB, null, 2));
        return defaultDB;
    }
}

// Save database
async function saveDatabase(data) {
    await fs.writeFile(DATABASE_FILE, JSON.stringify(data, null, 2));
}

// Authentication middleware
async function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ success: false, message: 'Access denied' });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.company = decoded.company;
        next();
    } catch (error) {
        return res.status(403).json({ success: false, message: 'Invalid token' });
    }
}

// Routes

// Verify password
app.post('/api/verify', async (req, res) => {
    try {
        const { password } = req.body;
        
        if (!password) {
            return res.status(400).json({ 
                success: false, 
                message: 'Password required' 
            });
        }

        const db = await loadDatabase();
        const company = db.companies.find(c => {
            return bcrypt.compareSync(password, c.passwordHash);
        });

        if (!company) {
            return res.status(401).json({ 
                success: false, 
                message: 'Invalid password' 
            });
        }

        // Generate JWT token
        const token = jwt.sign(
            { 
                company: company.name,
                id: company.id,
                exp: Math.floor(Date.now() / 1000) + (8 * 60 * 60) // 8 hours
            },
            JWT_SECRET
        );

        res.json({
            success: true,
            token,
            company: company.name
        });

    } catch (error) {
        console.error('Verify error:', error);
        res.status(500).json({ 
            success: false, 
            message: 'Server error' 
        });
    }
});

// Get documents for authenticated company
app.get('/api/documents', authenticateToken, async (req, res) => {
    try {
        const db = await loadDatabase();
        
        // Get company's documents
        const companyDocs = db.documents.filter(doc => 
            doc.companyId === req.company.id || 
            (Array.isArray(doc.companyId) && doc.companyId.includes(req.company.id))
        );

        res.json({
            success: true,
            documents: companyDocs.map(doc => ({
                id: doc.id,
                name: doc.name,
                description: doc.description,
                pdfUrl: doc.pdfUrl,
                uploadedAt: doc.uploadedAt
            }))
        });

    } catch (error) {
        console.error('Documents error:', error);
        res.status(500).json({ 
            success: false, 
            message: 'Server error' 
        });
    }
});

// Admin routes (password protected with admin password)
app.post('/api/admin/add-company', async (req, res) => {
    try {
        const { adminPassword, companyName, companyPassword } = req.body;
        
        if (adminPassword !== process.env.ADMIN_PASSWORD) {
            return res.status(401).json({ 
                success: false, 
                message: 'Unauthorized' 
            });
        }

        if (!companyName || !companyPassword) {
            return res.status(400).json({ 
                success: false, 
                message: 'Company name and password required' 
            });
        }

        const db = await loadDatabase();
        
        // Check if company exists
        if (db.companies.some(c => c.name === companyName)) {
            return res.status(400).json({ 
                success: false, 
                message: 'Company already exists' 
            });
        }

        // Hash password
        const salt = bcrypt.genSaltSync(10);
        const passwordHash = bcrypt.hashSync(companyPassword, salt);

        const newCompany = {
            id: Date.now().toString(),
            name: companyName,
            passwordHash,
            createdAt: new Date().toISOString()
        };

        db.companies.push(newCompany);
        await saveDatabase(db);

        res.json({
            success: true,
            message: 'Company added successfully',
            companyId: newCompany.id
        });

    } catch (error) {
        console.error('Add company error:', error);
        res.status(500).json({ 
            success: false, 
            message: 'Server error' 
        });
    }
});

app.post('/api/admin/add-document', async (req, res) => {
    try {
        const { adminPassword, companyId, name, description, pdfUrl } = req.body;
        
        if (adminPassword !== process.env.ADMIN_PASSWORD) {
            return res.status(401).json({ 
                success: false, 
                message: 'Unauthorized' 
            });
        }

        if (!companyId || !name || !description || !pdfUrl) {
            return res.status(400).json({ 
                success: false, 
                message: 'All fields required' 
            });
        }

        const db = await loadDatabase();

        const newDocument = {
            id: Date.now().toString(),
            companyId: Array.isArray(companyId) ? companyId : [companyId],
            name,
            description,
            pdfUrl,
            uploadedAt: new Date().toISOString()
        };

        db.documents.push(newDocument);
        await saveDatabase(db);

        res.json({
            success: true,
            message: 'Document added successfully',
            documentId: newDocument.id
        });

    } catch (error) {
        console.error('Add document error:', error);
        res.status(500).json({ 
            success: false, 
            message: 'Server error' 
        });
    }
});

// Health check
app.get('/api/health', (req, res) => {
    res.json({ 
        status: 'ok', 
        timestamp: new Date().toISOString() 
    });
});

// 404 handler
app.use('*', (req, res) => {
    res.status(404).json({ 
        success: false, 
        message: 'Endpoint not found' 
    });
});

// Error handler
app.use((err, req, res, next) => {
    console.error(err.stack);
    res.status(500).json({ 
        success: false, 
        message: 'Internal server error' 
    });
});

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});