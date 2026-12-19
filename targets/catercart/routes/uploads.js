const express = require("express");
const { db } = require("../db");
const { requireAuth } = require("../middleware/auth");
const { resolveInvoicePath } = require("../lib/validation");

const router = express.Router();

function downloadInvoice(req, res) {
  const resolved = resolveInvoicePath(req.query.name);
  if (!resolved) {
    return res.status(404).render("error", {
      title: "Not Found",
      message: "Invoice not found.",
    });
  }

  const order = db
    .prepare("SELECT id, user_id FROM orders WHERE invoice_file = ?")
    .get(resolved.fileName);

  if (!order || (order.user_id !== req.user.id && req.user.role !== "admin")) {
    return res.status(404).render("error", {
      title: "Not Found",
      message: "Invoice not found.",
    });
  }

  return res.download(resolved.filePath, resolved.fileName, (err) => {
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
