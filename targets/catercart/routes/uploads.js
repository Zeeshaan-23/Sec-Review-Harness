const path = require("path");
const express = require("express");
const config = require("../config");
const { db } = require("../db");
const { requireAuth } = require("../middleware/auth");
const { parsePositiveInt } = require("../lib/validation");

const router = express.Router();

function downloadInvoice(req, res) {
  const name = typeof req.query.name === "string" ? req.query.name : "";
  const match = name.match(/^invoice-(\d+)/);
  const orderId = match ? parsePositiveInt(match[1]) : null;
  if (!orderId) {
    return res.status(404).render("error", {
      title: "Not Found",
      message: "Invoice not found.",
    });
  }

  const order = db
    .prepare("SELECT id, user_id FROM orders WHERE id = ?")
    .get(orderId);

  if (!order || (order.user_id !== req.user.id && req.user.role !== "admin")) {
    return res.status(404).render("error", {
      title: "Not Found",
      message: "Invoice not found.",
    });
  }

  const filePath = path.join(config.invoicesDir, name);
  return res.download(filePath, path.basename(filePath), (err) => {
    if (err && !res.headersSent) {
      res.status(404).render("error", {
        title: "Not Found",
        message: "Invoice not found.",
      });
    }
  });
}

router.get("/invoices/download", requireAuth, downloadInvoice);

module.exports = router;
