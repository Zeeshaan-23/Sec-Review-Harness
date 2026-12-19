const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const express = require("express");
const rateLimit = require("express-rate-limit");
const jwt = require("jsonwebtoken");
const config = require("../config");
const { db } = require("../db");
const { isValidEmail, safeNextOrDefault } = require("../lib/validation");

const router = express.Router();
const fallbackHash = bcrypt.hashSync(crypto.randomBytes(16).toString("hex"), 10);

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: "Too many login attempts. Please try again later.",
});

const signupLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: "Too many signup attempts. Please try again later.",
});

function issueSessionCookie(res, user) {
  const token = jwt.sign({ sub: String(user.id) }, config.jwtSecret, {
    algorithm: "HS256",
    expiresIn: config.jwtExpiresIn,
  });
  res.cookie(config.cookieName, token, config.cookieOptions);
}

function renderSignup(req, res) {
  const nextPath = safeNextOrDefault(req.query.next, "/menu");
  res.render("signup", { error: null, values: { name: "", email: "" }, nextPath });
}

function handleSignup(req, res) {
  const name = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";
  const nextPath = safeNextOrDefault(req.body.next, "/menu");

  if (name.length < 2 || name.length > 80) {
    return res.status(400).render("signup", {
      error: "Name must be between 2 and 80 characters.",
      values: { name, email },
      nextPath,
    });
  }
  if (!isValidEmail(email)) {
    return res.status(400).render("signup", {
      error: "Enter a valid email address.",
      values: { name, email },
      nextPath,
    });
  }
  if (password.length < 8 || password.length > 128) {
    return res.status(400).render("signup", {
      error: "Password must be between 8 and 128 characters.",
      values: { name, email },
      nextPath,
    });
  }

  const existing = db.prepare("SELECT id FROM users WHERE email = ?").get(email);
  if (existing) {
    return res.status(409).render("signup", {
      error: "An account with that email already exists.",
      values: { name, email },
      nextPath,
    });
  }

  const passwordHash = bcrypt.hashSync(password, 10);
  const result = db
    .prepare("INSERT INTO users (email, name, password_hash, role) VALUES (?, ?, ?, 'customer')")
    .run(email, name, passwordHash);

  issueSessionCookie(res, { id: Number(result.lastInsertRowid) });
  return res.redirect(nextPath);
}

function renderLogin(req, res) {
  const nextPath = safeNextOrDefault(req.query.next, "/menu");
  res.render("login", { error: null, email: "", nextPath });
}

function handleLogin(req, res) {
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";
  const nextPath = safeNextOrDefault(req.body.next || req.query.next, "/menu");

  if (!isValidEmail(email) || password.length === 0 || password.length > 128) {
    return res.status(400).render("login", {
      error: "Invalid email or password.",
      email,
      nextPath,
    });
  }

  const user = db
    .prepare("SELECT id, email, name, password_hash, role FROM users WHERE email = ?")
    .get(email);

  const validPassword = bcrypt.compareSync(password, user ? user.password_hash : fallbackHash);
  if (!user || !validPassword) {
    return res.status(401).render("login", {
      error: "Invalid email or password.",
      email,
      nextPath,
    });
  }

  issueSessionCookie(res, user);
  return res.redirect(nextPath);
}

function handleLogout(req, res) {
  res.clearCookie(config.cookieName, {
    httpOnly: config.cookieOptions.httpOnly,
    sameSite: config.cookieOptions.sameSite,
    secure: config.cookieOptions.secure,
  });
  return res.redirect("/menu");
}

router.get("/signup", renderSignup);
router.post("/signup", signupLimiter, handleSignup);
router.get("/login", renderLogin);
router.post("/login", loginLimiter, handleLogin);
router.post("/logout", handleLogout);

module.exports = router;
