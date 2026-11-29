"use strict";

const { PRIVACY_POLICY_HTML } = require("../lib/privacy-html");

module.exports = function handler(req, res) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.status(405).end("Method Not Allowed");
    return;
  }
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "public, max-age=3600");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.status(200).end(req.method === "HEAD" ? "" : PRIVACY_POLICY_HTML);
};
