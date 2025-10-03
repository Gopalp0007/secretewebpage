require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const ejs = require("ejs");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET;
const MONGO_URI = process.env.MONGO_URI || "mongodb://127.0.0.1:27017/secretsDB";

if (!JWT_SECRET) {
  console.error("FATAL: JWT_SECRET not set in .env");
  process.exit(1);
}

app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));


mongoose
  .connect(MONGO_URI, { useNewUrlParser: true, useUnifiedTopology: true })
  .then(() => console.log("MongoDB connected"))
  .catch((err) => {
    console.error("MongoDB connection error:", err);
    process.exit(1);
  });

const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true, required: true },
  password: { type: String, required: true }
});

const secretSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
  secretText: String,
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model("User", userSchema);
const Secret = mongoose.model("Secret", secretSchema);


function authenticateToken(req, res, next) {
  const token = req.cookies?.token;
  if (!token) return res.redirect("/login");

  jwt.verify(token, JWT_SECRET, (err, payload) => {
    if (err) {
      return res.redirect("/login");
    }
    req.user = payload; // { id, name, email }
    next();
  });
}

function validateEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}
function validatePassword(pw) {
  return /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{6,}$/.test(pw);
}


app.get("/", (req, res) => res.render("home"));

app.get("/register", (req, res) => res.render("register", { error: null }));
app.get("/login", (req, res) => res.render("login", { error: null }));

app.get("/secrets", authenticateToken, async (req, res) => {
  try {
    const secrets = await Secret.find({ userId: req.user.id }).sort({ createdAt: -1 }).lean();
    res.render("secrets", { user: req.user, secrets });
  } catch (err) {
    console.error(err);
    res.sendStatus(500);
  }
});

app.get("/submit", authenticateToken, (req, res) => {
  res.render("submit", { user: req.user, error: null });
});


app.post("/register", async (req, res) => {
  try {
    const { name, username: email, password } = req.body;

    if (!name || !email || !password) {
      return res.render("register", { error: "Please fill all fields." });
    }
    if (!validateEmail(email)) {
      return res.render("register", { error: "Invalid email format." });
    }
    if (!validatePassword(password)) {
      return res.render("register", { error: "Password must be 6+ chars, include uppercase, lowercase and a number." });
    }

    const existing = await User.findOne({ email });
    if (existing) {
      return res.render("register", { error: "Email already registered. Please login." });
    }

    const hashed = await bcrypt.hash(password, 10);
    const user = new User({ name, email, password: hashed });
    await user.save();

    return res.redirect("/login");
  } catch (err) {
    console.error(err);
    return res.render("register", { error: "Server error. Try again." });
  }
});


app.post("/login", async (req, res) => {
  try {
    const { username: email, password } = req.body;
    if (!email || !password) return res.render("login", { error: "Please fill all fields." });

    if (!validateEmail(email)) return res.render("login", { error: "Invalid email format." });

    const user = await User.findOne({ email });
    if (!user) return res.render("login", { error: "User not found. Please register." });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.render("login", { error: "Wrong password." });

    const payload = { id: user._id, name: user.name, email: user.email };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: "1h" });

    res.cookie("token", token, {
      httpOnly: true,
      secure: false, // set to true in production with HTTPS
      sameSite: "lax",
      maxAge: 60 * 60 * 1000 // 1 hour
    });

    res.redirect("/secrets");
  } catch (err) {
    console.error(err);
    res.render("login", { error: "Server error. Try again." });
  }
});


app.get("/logout", (req, res) => {
  res.clearCookie("token");
  res.redirect("/login");
});


app.post("/submit", authenticateToken, async (req, res) => {
  try {
    const { secret } = req.body;
    if (!secret || secret.trim().length === 0) {
      return res.render("submit", { user: req.user, error: "Enter a secret before submitting." });
    }
    const s = new Secret({ userId: req.user.id, secretText: secret.trim() });
    await s.save();
    return res.redirect("/secrets");
  } catch (err) {
    console.error(err);
    return res.render("submit", { user: req.user, error: "Could not submit secret." });
  }
});


app.listen(PORT, () => console.log(`Server started on http://localhost:${PORT}`));
