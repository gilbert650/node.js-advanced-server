// ======================================================
// ADVANCED NODE.JS SERVER
// Express + MySQL + JWT + CRUD + Security
// ======================================================

// INSTALL PACKAGES
// npm init -y
// npm install express mysql2 bcryptjs jsonwebtoken cors dotenv helmet morgan express-rate-limit cookie-parser multer uuid
// npm install --save-dev nodemon

// ======================================================
// PROJECT STRUCTURE
// ======================================================

/*

advanced-server/
│
├── server.js
├── .env
├── package.json
│
├── config/
│   └── db.js
│
├── middleware/
│   ├── auth.js
│   └── upload.js
│
├── routes/
│   ├── authRoutes.js
│   └── studentRoutes.js
│
├── controllers/
│   ├── authController.js
│   └── studentController.js
│
├── uploads/
│
└── models/
    └── createTables.js

*/

// ======================================================
// FILE: .env
// ======================================================

PORT=5000

DB_HOST=localhost
DB_USER=root
DB_PASSWORD=
DB_NAME=advanced_system

JWT_SECRET=mysecretkey

// ======================================================
// FILE: config/db.js
// ======================================================

const mysql = require("mysql2");

const db = mysql.createConnection({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME
});

db.connect((err) => {
    if (err) {
        console.log("Database Error");
        console.log(err);
    } else {
        console.log("MySQL Connected");
    }
});

module.exports = db;

// ======================================================
// FILE: models/createTables.js
// ======================================================

const db = require("../config/db");

const usersTable = `
CREATE TABLE IF NOT EXISTS users(
    id INT AUTO_INCREMENT PRIMARY KEY,
    fullname VARCHAR(100),
    email VARCHAR(100) UNIQUE,
    password VARCHAR(255),
    role VARCHAR(50) DEFAULT 'student',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`;

const studentsTable = `
CREATE TABLE IF NOT EXISTS students(
    id INT AUTO_INCREMENT PRIMARY KEY,
    fullname VARCHAR(100),
    email VARCHAR(100),
    course VARCHAR(100),
    image VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
`;

db.query(usersTable);
db.query(studentsTable);

console.log("Tables Ready");

// ======================================================
// FILE: middleware/auth.js
// ======================================================

const jwt = require("jsonwebtoken");

const verifyToken = (req, res, next) => {

    const token = req.headers.authorization;

    if (!token) {
        return res.status(401).json({
            message: "Access Denied"
        });
    }

    try {

        const verified = jwt.verify(token, process.env.JWT_SECRET);

        req.user = verified;

        next();

    } catch (error) {

        res.status(400).json({
            message: "Invalid Token"
        });

    }

};

module.exports = verifyToken;

// ======================================================
// FILE: middleware/upload.js
// ======================================================

const multer = require("multer");
const { v4: uuidv4 } = require("uuid");

const storage = multer.diskStorage({

    destination: (req, file, cb) => {
        cb(null, "uploads/");
    },

    filename: (req, file, cb) => {

        const uniqueName =
            uuidv4() + "-" + file.originalname;

        cb(null, uniqueName);
    }

});

const upload = multer({ storage });

module.exports = upload;

// ======================================================
// FILE: controllers/authController.js
// ======================================================

const db = require("../config/db");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

// REGISTER
exports.register = async (req, res) => {

    const { fullname, email, password } = req.body;

    const hashedPassword =
        await bcrypt.hash(password, 10);

    const sql = `
    INSERT INTO users(fullname,email,password)
    VALUES(?,?,?)
    `;

    db.query(
        sql,
        [fullname, email, hashedPassword],
        (err, result) => {

            if (err) {
                return res.status(500).json(err);
            }

            res.json({
                message: "User Registered"
            });

        }
    );

};

// LOGIN
exports.login = (req, res) => {

    const { email, password } = req.body;

    const sql =
        "SELECT * FROM users WHERE email=?";

    db.query(sql, [email], async (err, result) => {

        if (err) {
            return res.status(500).json(err);
        }

        if (result.length === 0) {
            return res.status(404).json({
                message: "User Not Found"
            });
        }

        const user = result[0];

        const validPassword =
            await bcrypt.compare(
                password,
                user.password
            );

        if (!validPassword) {

            return res.status(400).json({
                message: "Wrong Password"
            });

        }

        const token = jwt.sign(
            {
                id: user.id,
                email: user.email,
                role: user.role
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "1d"
            }
        );

        res.json({
            message: "Login Success",
            token
        });

    });

};

// ======================================================
// FILE: controllers/studentController.js
// ======================================================

const db2 = require("../config/db");

// CREATE STUDENT
exports.createStudent = (req, res) => {

    const { fullname, email, course } = req.body;

    const image = req.file
        ? req.file.filename
        : null;

    const sql = `
    INSERT INTO students(fullname,email,course,image)
    VALUES(?,?,?,?)
    `;

    db2.query(
        sql,
        [fullname, email, course, image],
        (err, result) => {

            if (err) {
                return res.status(500).json(err);
            }

            res.json({
                message: "Student Added"
            });

        }
    );

};

// GET ALL
exports.getStudents = (req, res) => {

    db2.query(
        "SELECT * FROM students",
        (err, result) => {

            if (err) {
                return res.status(500).json(err);
            }

            res.json(result);

        }
    );

};

// GET ONE
exports.getStudent = (req, res) => {

    db2.query(
        "SELECT * FROM students WHERE id=?",
        [req.params.id],
        (err, result) => {

            if (err) {
                return res.status(500).json(err);
            }

            res.json(result);

        }
    );

};

// UPDATE
exports.updateStudent = (req, res) => {

    const { fullname, email, course } = req.body;

    const sql = `
    UPDATE students
    SET fullname=?, email=?, course=?
    WHERE id=?
    `;

    db2.query(
        sql,
        [
            fullname,
            email,
            course,
            req.params.id
        ],
        (err, result) => {

            if (err) {
                return res.status(500).json(err);
            }

            res.json({
                message: "Student Updated"
            });

        }
    );

};

// DELETE
exports.deleteStudent = (req, res) => {

    db2.query(
        "DELETE FROM students WHERE id=?",
        [req.params.id],
        (err, result) => {

            if (err) {
                return res.status(500).json(err);
            }

            res.json({
                message: "Student Deleted"
            });

        }
    );

};

// ======================================================
// FILE: routes/authRoutes.js
// ======================================================

const express = require("express");

const router = express.Router();

const {
    register,
    login
} = require("../controllers/authController");

router.post("/register", register);

router.post("/login", login);

module.exports = router;

// ======================================================
// FILE: routes/studentRoutes.js
// ======================================================

const express2 = require("express");

const router2 = express2.Router();

const verifyToken =
    require("../middleware/auth");

const upload =
    require("../middleware/upload");

const {
    createStudent,
    getStudents,
    getStudent,
    updateStudent,
    deleteStudent
} = require("../controllers/studentController");

// CRUD ROUTES

router2.post(
    "/",
    verifyToken,
    upload.single("image"),
    createStudent
);

router2.get(
    "/",
    verifyToken,
    getStudents
);

router2.get(
    "/:id",
    verifyToken,
    getStudent
);

router2.put(
    "/:id",
    verifyToken,
    updateStudent
);

router2.delete(
    "/:id",
    verifyToken,
    deleteStudent
);

module.exports = router2;

// ======================================================
// FILE: server.js
// ======================================================

require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const morgan = require("morgan");
const rateLimit =
    require("express-rate-limit");

const app = express();

// DATABASE
require("./config/db");

// CREATE TABLES
require("./models/createTables");

// MIDDLEWARE
app.use(cors());

app.use(express.json());

app.use(express.urlencoded({
    extended: true
}));

app.use(helmet());

app.use(morgan("dev"));

app.use("/uploads",
    express.static("uploads")
);

// RATE LIMITER
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100
});

app.use(limiter);

// ROUTES
app.use(
    "/api/auth",
    require("./routes/authRoutes")
);

app.use(
    "/api/students",
    require("./routes/studentRoutes")
);

// HOME
app.get("/", (req, res) => {

    res.json({
        message:
            "Advanced Node.js Server Running"
    });

});

// SERVER
const PORT =
    process.env.PORT || 5000;

app.listen(PORT, () => {

    console.log(
        `Server Running on Port ${PORT}`
    );

});

// ======================================================
// MYSQL DATABASE
// ======================================================

/*

CREATE DATABASE advanced_system;

*/

// ======================================================
// API ENDPOINTS
// ======================================================

/*

AUTH

POST
/api/auth/register

POST
/api/auth/login


STUDENTS CRUD

POST
/api/students

GET
/api/students

GET
/api/students/1

PUT
/api/students/1

DELETE
/api/students/1

*/

// ======================================================
// RUN PROJECT
// ======================================================

/*

npm install

npx nodemon server.js

*/

// ======================================================
// FEATURES
// ======================================================

/*

*/