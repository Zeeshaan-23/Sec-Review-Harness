const jwt = require("jsonwebtoken");
const config = require("../config");
const { db } = require("../db");
const { safeNextOrDefault } = require("../lib/validation");

function extractToken(req) {
  const cookieToken = req.cookies && req.cookies[config.cookieName];
  if (typeof cookieToken === "string" && cookieToken.length > 0) {
    return cookieToken;
  }
  const authHeader = req.get("Authorization");
  if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7).trim();
  }
  return null;
}

function attachUser(req, res, next) {
  req.user = null;
  res.locals.user = null;
  res.locals.cartCount = 0;

  const token = extractToken(req);
  if (!token) {
    return next();
  }

  try {
    const payload = jwt.verify(token, config.jwtSecret, {
      algorithms: config.jwtAlgorithms,
    });
    const userId = Number(payload.sub);
    if (!Number.isSafeInteger(userId) || userId <= 0) {
      return next();
    }
    const user = db
      .prepare("SELECT id, email, name, role FROM users WHERE id = ?")
      .get(userId);
    if (!user) {
      return next();
    }
    const cartRow = db
      .prepare("SELECT COALESCE(SUM(quantity), 0) AS total FROM cart_items WHERE user_id = ?")
      .get(user.id);
    req.user = user;
    res.locals.user = user;
    res.locals.cartCount = cartRow ? cartRow.total : 0;
  } catch {
    req.user = null;
  }

  return next();
}

function requireAuth(req, res, next) {
  if (req.user) {
    return next();
  }
  if (req.accepts("html") && !req.xhr && !req.path.startsWith("/api/")) {
    const nextUrl = safeNextOrDefault(req.originalUrl, "/menu");
    return res.redirect(`/login?next=${encodeURIComponent(nextUrl)}`);
  }
  return res.status(401).json({ error: "Authentication required" });
}

function requireAdmin(req, res, next) {
  if (!req.user) {
    return requireAuth(req, res, next);
  }
  if (req.user.role !== "admin") {
    return res.status(403).render("error", {
      title: "Forbidden",
      message: "You do not have permission to view this page.",
    });
  }
  return next();
}

function checkSameOrigin(req, res, next) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) {
    return next();
  }
  const origin = req.get("Origin");
  if (!origin) {
    return next();
  }
  try {
    const originHost = new URL(origin).host;
    if (originHost !== req.get("Host")) {
      return res.status(403).render("error", {
        title: "Forbidden",
        message: "Cross-origin request rejected.",
      });
    }
  } catch {
    return res.status(403).render("error", {
      title: "Forbidden",
      message: "Invalid request origin.",
    });
  }
  return next();
}

module.exports = {
  attachUser,
  requireAuth,
  requireAdmin,
  checkSameOrigin,
};
