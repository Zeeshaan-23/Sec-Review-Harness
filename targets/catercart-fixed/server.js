const path = require("path");
const cookieParser = require("cookie-parser");
const express = require("express");
const helmet = require("helmet");
const config = require("./config");
const { initDb } = require("./db");
const { formatMoney } = require("./lib/validation");
const { attachUser, checkSameOrigin } = require("./middleware/auth");
const adminRoutes = require("./routes/admin");
const authRoutes = require("./routes/auth");
const menuRoutes = require("./routes/menu");
const orderRoutes = require("./routes/orders");
const uploadRoutes = require("./routes/uploads");

const app = express();

app.set("view engine", "ejs");
app.set("views", path.resolve(__dirname, "views"));
app.disable("x-powered-by");

const isLocalHttpDev = !config.isProduction && config.host === "127.0.0.1";

app.use(
  helmet({
    contentSecurityPolicy: isLocalHttpDev
      ? {
          useDefaults: true,
          directives: {
            upgradeInsecureRequests: null,
          },
        }
      : true,
    strictTransportSecurity: !isLocalHttpDev,
    referrerPolicy: { policy: "same-origin" },
  })
);
app.use(express.urlencoded({ extended: false, limit: "32kb" }));
app.use(express.json({ limit: "32kb" }));
app.use(cookieParser());
app.use("/public", express.static(path.resolve(__dirname, "public")));
app.use((req, res, next) => {
  res.locals.formatMoney = formatMoney;
  next();
});
app.use(checkSameOrigin);
app.use(attachUser);

app.use(authRoutes);
app.use(menuRoutes);
app.use(orderRoutes);
app.use(adminRoutes);
app.use(uploadRoutes);

function handleNotFound(req, res) {
  res.status(404).render("error", {
    title: "Not Found",
    message: "The page you requested does not exist.",
  });
}

function handleError(err, req, res, next) {
  console.error("Unhandled request error:", err.message);
  if (res.headersSent) {
    return next(err);
  }
  return res.status(500).render("error", {
    title: "Server Error",
    message: "Something went wrong. Please try again.",
  });
}

app.use(handleNotFound);
app.use(handleError);

function start() {
  initDb();
  app.listen(config.port, config.host, () => {
    console.log(`CaterCart running at http://${config.host}:${config.port}`);
  });
}

if (require.main === module) {
  start();
}

module.exports = { app, start };
