const express = require("express");
const PKCS11Signer = require("./signer");
const config = require("./config");

const app = express();
app.use(express.json());

let signer = null;

// Initialize signer on startup
function initSigner() {
  signer = new PKCS11Signer();
  signer.initialize();
}

// Graceful shutdown
function shutdown() {
  if (signer) {
    signer.close();
  }
  process.exit(0);
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

// ─── API Endpoints ────────────────────────────────────────

/**
 * GET /info
 * Returns token information.
 */
app.get("/info", (req, res) => {
  try {
    const info = signer.getTokenInfo();
    res.json(info);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /keys
 * Lists all certificates and keys on the token.
 */
app.get("/keys", (req, res) => {
  try {
    const objects = signer.listObjects();
    res.json(objects);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * GET /certificate?keyId=xx
 * Returns the DER certificate as base64.
 */
app.get("/certificate", (req, res) => {
  try {
    const cert = signer.getCertificate(req.query.keyId);
    res.json({
      certificate: cert.toString("base64"),
      format: "DER (base64 encoded)",
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * POST /sign-hash
 * Signs a pre-computed hash (raw signing, no hashing by token).
 *
 * Body:
 *   hash      - hex-encoded hash to sign (required)
 *   mechanism - "RSA_PKCS" (default) or "ECDSA"
 *   keyId     - CKA_ID of private key (optional, hex)
 *
 * Response:
 *   signature - base64-encoded signature
 */
app.post("/sign-hash", (req, res) => {
  try {
    const { hash, mechanism, keyId } = req.body;

    if (!hash || typeof hash !== "string") {
      return res.status(400).json({ error: "hash is required (hex string)" });
    }
    if (!/^[0-9a-fA-F]+$/.test(hash)) {
      return res.status(400).json({ error: "hash must be a valid hex string" });
    }

    const sig = signer.sign(hash, mechanism || "RSA_PKCS", keyId);
    res.json({
      signature: sig.toString("base64"),
      signatureHex: sig.toString("hex"),
      mechanism: mechanism || "RSA_PKCS",
      hashLength: hash.length / 2,
      signatureLength: sig.length,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/**
 * POST /sign-data
 * Signs raw data (token performs hashing + signing).
 *
 * Body:
 *   data      - the data string to sign (required)
 *   mechanism - "SHA256_RSA_PKCS" (default), "SHA1_RSA_PKCS", "ECDSA_SHA256"
 *   keyId     - CKA_ID of private key (optional, hex)
 *
 * Response:
 *   signature - base64-encoded signature
 */
app.post("/sign-data", (req, res) => {
  try {
    const { data, mechanism, keyId } = req.body;

    if (!data || typeof data !== "string") {
      return res.status(400).json({ error: "data is required (string)" });
    }

    const sig = signer.signData(data, mechanism || "SHA256_RSA_PKCS", keyId);
    res.json({
      signature: sig.toString("base64"),
      signatureHex: sig.toString("hex"),
      mechanism: mechanism || "SHA256_RSA_PKCS",
      dataLength: Buffer.byteLength(data, "utf8"),
      signatureLength: sig.length,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── Start Server ─────────────────────────────────────────

try {
  initSigner();
  app.listen(config.port, () => {
    console.log(`PKCS#11 Signing API running on http://localhost:${config.port}`);
    console.log("Endpoints:");
    console.log("  GET  /info          - Token information");
    console.log("  GET  /keys          - List keys & certificates");
    console.log("  GET  /certificate   - Get certificate (DER/base64)");
    console.log("  POST /sign-hash     - Sign a pre-computed hash");
    console.log("  POST /sign-data     - Sign raw data (token hashes)");
  });
} catch (err) {
  console.error("Failed to initialize PKCS#11:", err.message);
  console.error("\nCheck that:");
  console.error("  1. PKCS11_LIBRARY path is correct in config.js");
  console.error("  2. The token is inserted");
  console.error("  3. TOKEN_PIN is correct");
  process.exit(1);
}

// Install additional components for Windows 11 SDK
