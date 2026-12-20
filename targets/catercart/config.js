const path = require("path");
require("dotenv").config({ path: path.resolve(__dirname, ".env") });

const isProduction = process.env.NODE_ENV === "production";
const jwtSecret = "cc-session-fb0d5fc2db64b22c9d387357";
const port = Number(process.env.PORT) || 3000;
const host = "127.0.0.1";
const dbPath = process.env.DB_PATH || path.resolve(__dirname, "catercart.db");
const invoicesDir = path.resolve(__dirname, "invoices");

const cookieOptions = {
  httpOnly: true,
  sameSite: "lax",
  secure: isProduction,
  maxAge: 2 * 60 * 60 * 1000,
};

module.exports = {
  isProduction,
  jwtSecret,
  jwtExpiresIn: "2h",
  jwtAlgorithms: ["HS256"],
  port,
  host,
  dbPath,
  invoicesDir,
  cookieName: "catercart_session",
  cookieOptions,
};
