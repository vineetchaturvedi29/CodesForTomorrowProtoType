const express = require('express');
const cors = require('cors');
const server = express();
const http = require('http').createServer(server);
const io = require('socket.io')(http, {
    cors: {
        origin: '*',
        methods: ['GET', 'POST']
    }
});
const db = require('./db');
const Ajv = require('ajv');
const addFormats = require('ajv-formats');
const ajvErrors = require('ajv-errors');
require('dotenv').config();
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const authenticateToken = require('./middleware/auth');
const fileUpload = require('express-fileupload');
const bodyParser = require('body-parser');

server.use(cors({
    origin: '*',
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

server.use(express.json());
server.use(fileUpload());
server.use(bodyParser.urlencoded({ extended: false }));
server.use(bodyParser.json());

const ajv = new Ajv({ allErrors: true, coerceTypes: true });
addFormats(ajv);
ajvErrors(ajv);

const port = process.env.APP_PORT;
const activeUsers = {};

io.on('connection', (socket) => {
    socket.on('login', (userId) => {
        if (activeUsers[userId]) {
            const previousSocketId = activeUsers[userId];
            io.to(previousSocketId).emit('forceLogout');
            io.sockets.sockets.get(previousSocketId)?.disconnect();
        }
        activeUsers[userId] = socket.id;
    });

    socket.on('joinRoom', (roomName) => {
        socket.join(roomName);
    });

    socket.on('messageToRoom', ({ roomName, message }) => {
        io.to(roomName).emit('newMessage', message);
    });

    socket.on('disconnect', () => {
        for (const userId in activeUsers) {
            if (activeUsers[userId] === socket.id) {
                delete activeUsers[userId];
                break;
            }
        }
    });
});

const schema = {
    type: 'object',
    properties: {
        name: { type: 'string', minLength: 2, maxLength: 50 },
        email: { type: 'string', format: 'email', minLength: 5, maxLength: 50 },
        age: { type: 'number', minimum: 1, maximum: 150 },
        password: { type: 'string', minLength: 8, maxLength: 25 }
    },
    required: ['name', 'email', 'age', 'password'],
    additionalProperties: false,
    errorMessage: {
        required: {
            name: 'Name is required',
            email: 'Email is required',
            age: 'Age is required',
            password: 'Password is required'
        },
        properties: {
            name: 'Name must be between 2 and 50 characters',
            email: 'Email must be valid and between 5 and 50 characters',
            age: 'Age must be between 1 and 150',
            password: 'Password must be between 8 and 25 characters'
        },
        additionalProperties: 'No additional properties allowed'
    }
};

function validateUser(req, res, next) {
    const validate = ajv.compile(schema);
    const valid = validate(req.body);
    if (!valid) {
        return res.status(400).json({
            message: 'Validation failed',
            errors: validate.errors
        });
    }
    next();
}

server.get('/', (req, res) => {
    res.send('Hello vineet');
});

server.post('/register', validateUser, async (req, res) => {
    try {
        const { name, age, password, email } = req.body;
        const [checkExistingUser] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
        if (checkExistingUser.length > 0) {
            return res.status(400).json({ message: 'Email already exists' });
        }
        const hashPassword = await bcrypt.hash(password, 10);
        const [result] = await db.query('INSERT INTO users (name, age, email, password) VALUES (?, ?, ?, ?)', [name, age, email, hashPassword]);
        io.emit('userRegistered', { id: result.insertId, name, age, email });
        res.status(201).json({
            id: result.insertId,
            name,
            age,
            email
        });
    } catch (error) {
        res.status(500).json({ message: 'Internal server error' });
    }
});

const loginSchema = {
    type: 'object',
    properties: {
        email: { type: 'string', format: 'email', minLength: 5, maxLength: 50 },
        password: { type: 'string', minLength: 8, maxLength: 25 }
    },
    required: ['email', 'password'],
    additionalProperties: false,
    errorMessage: {
        required: {
            email: 'Email is required',
            password: 'Password is required'
        },
        properties: {
            email: 'Email must be valid and between 5 and 50 characters',
            password: 'Password must be between 8 and 25 characters'
        },
        additionalProperties: 'No additional properties allowed'
    }
};

function validLogin(req, res, next) {
    const validate = ajv.compile(loginSchema);
    const valid = validate(req.body);
    if (!valid) {
        return res.status(400).json({
            message: 'Validation failed',
            errors: validate.errors
        });
    }
    next();
}

server.post('/login', validLogin, async (req, res) => {
    try {
        const { email, password } = req.body;
        const [users] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
        if (!users[0]) {
            return res.status(400).json({ message: 'Invalid email or password' });
        }
        const isPasswordMatch = await bcrypt.compare(password, users[0].password);
        if (!isPasswordMatch) {
            return res.status(400).json({ message: 'Invalid email or password' });
        }
        const token = jwt.sign(
            {
                userId: users[0].id,
                email: users[0].email
            },
            process.env.JWT_SECRET,
            { expiresIn: process.env.JWT_EXPIRES }
        );
        if (activeUsers[users[0].id]) {
            const previousSocketId = activeUsers[users[0].id];
            io.to(previousSocketId).emit('forceLogout');
            io.sockets.sockets.get(previousSocketId)?.disconnect();
        }
        res.json({
            message: 'Login successful',
            token
        });
    } catch (error) {
        res.status(500).json({ message: 'Internal server error' });
    }
});

server.get('/profile', authenticateToken, async (req, res) => {
    try {
        const [users] = await db.query('SELECT id, name, age, email FROM users WHERE id = ?', [req.user.userId]);
        const user = users[0];
        if (!user) {
            return res.status(404).json({ message: 'User not found' });
        }
        res.json({ user });
    } catch (error) {
        res.status(500).json({ message: 'Internal server error' });
    }
});

http.listen(port, () => {
    console.log(`Server is running on port ${port}`);
});
