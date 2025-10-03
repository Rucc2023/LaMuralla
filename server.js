require('dotenv').config();
const express = require('express');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { MongoClient } = require('mongodb');
const bodyParser = require('body-parser');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const xss = require('xss');
const rateLimit = require('express-rate-limit');
const slowDown = require('express-slow-down');
const validator = require('validator');
const csurf = require('csurf');
const cookieParser = require('cookie-parser');
const { body, validationResult } = require('express-validator');

const app = express();
const port = 3000;

// Configura EJS como motor de plantillas y la ubicación de las vistas
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

const httpsOptions = {
    key: fs.readFileSync(path.join(__dirname, 'localhost-key.pem')),
    cert: fs.readFileSync(path.join(__dirname, 'localhost.pem'))
};

const client = new MongoClient(process.env.MONGO_URI);
const dbName = 'TryIt';
const JWT_SECRET = process.env.JWT_SECRET;

let db;

// --- Middleware ---
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));
app.disable('x-powered-by');

app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'", "'unsafe-inline'"],
        },
    },
    hsts: {
        maxAge: 31536000,
        includeSubDomains: true,
        preload: true
    }
}));

const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 50,
    message: 'Demasiadas peticiones desde esta IP, por favor intenta de nuevo después de 15 minutos.'
});

const speedLimiter = slowDown({
    windowMs: 15 * 60 * 1000,
    delayAfter: 5,
    delayMs: () => 500
});

app.use('/api/', speedLimiter, limiter);

// Middleware CSRF: requiere `cookieParser`
const csrfProtection = csurf({ cookie: true });
app.use(csrfProtection);

app.use((req, res, next) => {
    req.db = db;
    next();
});

function authenticateToken(req, res, next) {
    const token = req.cookies.token;
    if (!token) return res.sendStatus(401);

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
}

// --- Rutas de la API ---
app.post('/api/register',
    // Middleware de express-validator y el resto del código...
    body('username').trim().isLength({ min: 3 }).escape(),
    body('password').isStrongPassword({
        minLength: 8,
        minLowercase: 1,
        minUppercase: 1,
        minNumbers: 1,
        minSymbols: 1,
    }),
    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }

        const { username, password } = req.body;
        const safeUsername = xss(username);

        try {
            const collection = req.db.collection('users');
            const hashedPassword = await bcrypt.hash(password, 12);
            await collection.insertOne({ username: safeUsername, password: hashedPassword });
            res.status(201).json({ message: 'Usuario registrado exitosamente.' });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Error al registrar el usuario.' });
        }
    });

app.post('/api/login', async (req, res) => {
    const { username, password } = req.body;
    const safeUsername = xss(username);

    try {
        const user = await req.db.collection('users').findOne({ username: safeUsername });
        if (user && await bcrypt.compare(password, user.password)) {
            const accessToken = jwt.sign({ username: user.username }, JWT_SECRET, { expiresIn: '1h' });
            res.cookie('token', accessToken, {
                httpOnly: true,
                secure: true,
                sameSite: 'strict',
            });
            res.redirect('/inicio');
        } else {
            res.status(401).send('Credenciales inválidas. <a href="/login">Volver a intentar</a>');
        }
    } catch (err) {
        console.error(err);
        res.status(500).json({ message: 'Error en el servidor.' });
    }
});

// --- Rutas de las páginas ---
app.get('/', (req, res) => {
    res.redirect('/login');
});

// ¡Cambiado! Ahora renderizamos la plantilla EJS
app.get('/login', csrfProtection, (req, res) => {
    res.render('login', { csrfToken: req.csrfToken() });
});

app.get('/inicio', authenticateToken, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'inicio.html'));
});

app.get('/api/data', authenticateToken, (req, res) => {
    res.json({ message: `¡Bienvenido ${req.user.username}! Estos son datos protegidos.` });
});

// Ruta de cierre de sesión
app.get('/logout', (req, res) => {
    // Elimina la cookie del token, especificando que se encuentra en la ruta raíz
    res.clearCookie('token', { path: '/' });
    // Redirige al usuario a la página de inicio de sesión
    res.redirect('/login');
});


// --- Función de arranque del Servidor ---
async function startServer() {
    try {
        await client.connect();
        db = client.db(dbName);
        console.log(`✅ Conectado exitosamente a la base de datos: ${dbName}`);

        https.createServer(httpsOptions, app).listen(port, () => {
            console.log(`🚀 Servidor corriendo de forma segura en https://localhost:${port}`);
        });

    } catch (err) {
        console.error("❌ No se pudo conectar a la base de datos.", err);
        process.exit(1);
    }
}

startServer();