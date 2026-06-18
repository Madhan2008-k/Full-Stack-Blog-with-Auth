const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();

app.use(express.json());
app.use(cors());

// MongoDB Connection
mongoose.connect("mongodb://127.0.0.1:27017/blogdb")
.then(() => console.log("MongoDB Connected"))
.catch(err => console.log(err));

// User Schema
const UserSchema = new mongoose.Schema({
    username: String,
    email: String,
    password: String
});

const User = mongoose.model("User", UserSchema);

// Blog Schema
const BlogSchema = new mongoose.Schema({
    title: String,
    content: String,
    author: String,
    createdAt: {
        type: Date,
        default: Date.now
    }
});

const Blog = mongoose.model("Blog", BlogSchema);

// JWT Middleware
const verifyToken = (req, res, next) => {
    const token = req.headers.authorization;

    if (!token) {
        return res.status(401).json({
            message: "Access Denied"
        });
    }

    try {
        const verified = jwt.verify(token, "SECRET_KEY");
        req.user = verified;
        next();
    } catch {
        res.status(400).json({
            message: "Invalid Token"
        });
    }
};

// Register
app.post("/register", async (req, res) => {
    try {
        const { username, email, password } = req.body;

        const hashedPassword = await bcrypt.hash(password, 10);

        const user = new User({
            username,
            email,
            password: hashedPassword
        });

        await user.save();

        res.json({
            message: "User Registered Successfully"
        });
    } catch (err) {
        res.status(500).json({
            error: err.message
        });
    }
});

// Login
app.post("/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = await User.findOne({ email });

        if (!user) {
            return res.status(404).json({
                message: "User Not Found"
            });
        }

        const validPassword = await bcrypt.compare(
            password,
            user.password
        );

        if (!validPassword) {
            return res.status(400).json({
                message: "Invalid Password"
            });
        }

        const token = jwt.sign(
            { id: user._id },
            "SECRET_KEY"
        );

        res.json({
            message: "Login Successful",
            token
        });

    } catch (err) {
        res.status(500).json({
            error: err.message
        });
    }
});

// Create Blog
app.post("/blogs", verifyToken, async (req, res) => {
    try {
        const { title, content, author } = req.body;

        const blog = new Blog({
            title,
            content,
            author
        });

        await blog.save();

        res.json({
            message: "Blog Created",
            blog
        });

    } catch (err) {
        res.status(500).json({
            error: err.message
        });
    }
});

// Get All Blogs
app.get("/blogs", async (req, res) => {
    try {
        const blogs = await Blog.find();
        res.json(blogs);
    } catch (err) {
        res.status(500).json({
            error: err.message
        });
    }
});

// Delete Blog
app.delete("/blogs/:id", verifyToken, async (req, res) => {
    try {
        await Blog.findByIdAndDelete(req.params.id);

        res.json({
            message: "Blog Deleted"
        });

    } catch (err) {
        res.status(500).json({
            error: err.message
        });
    }
});

// Start Server
app.listen(5000, () => {
    console.log("Server running on http://localhost:5000");
});