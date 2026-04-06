---

# Project Overview

This project provides a Node.js library and API server for interacting with PKCS#11-compatible cryptographic tokens (such as smart cards and HSMs). It allows you to:
- Initialize and authenticate with a PKCS#11 token
- List certificates and keys on the token
- Sign data or hashes using private keys on the token
- Retrieve certificates from the token

## Requirements
- Node.js v14 or higher (latest LTS recommended)
- A PKCS#11-compatible library (DLL/SO) for your token/HSM
- Visual Studio with C++ build tools (for Windows, required by `pkcs11js`)

## Usage as a Library
```js
const PKCS11Signer = require('./signer');
const signer = new PKCS11Signer();
signer.initialize();
const info = signer.getTokenInfo();
console.log(info);
const objects = signer.listObjects();
console.log(objects);
// Sign data...
signer.close();
```

## Troubleshooting
- If you see errors about Visual Studio or C++ tools, install the "Desktop development with C++" workload in Visual Studio.
- Make sure your PKCS#11 library path is correct and accessible.

## License
MIT

# PKCS#11 Signing API (Node.js)

API server for digital signing using a hardware token (MiniLectore) via PKCS#11.

## Setup

```bash
npm install
```

## Configuration

Edit `config.js` or use environment variables:

| Variable | Default | Description |
|---|---|---|
| `PKCS11_LIBRARY` | `C:/Program Files/MiniLectore/pkcs11.dll` | Path to PKCS#11 DLL |
| `TOKEN_PIN` | `1234` | Token PIN |
| `SLOT_INDEX` | `0` | Slot index |
| `PORT` | `3000` | Server port |

```bash
# Example: run with custom config
set PKCS11_LIBRARY=C:\Drivers\MiniLectore\pkcs11.dll
set TOKEN_PIN=5678
npm start
```

## API Endpoints

### `GET /info` — Token Info
```bash
curl http://localhost:3000/info
```

### `GET /keys` — List Keys & Certificates
```bash
curl http://localhost:3000/keys
```

### `GET /certificate` — Get Certificate
```bash
curl http://localhost:3000/certificate
# Or with specific key ID:
curl "http://localhost:3000/certificate?keyId=01"
```

### `POST /sign-hash` — Sign a Pre-computed Hash
Use when you already have a hash (SHA-256, etc.) and want raw signing.

```bash
curl -X POST http://localhost:3000/sign-hash \
  -H "Content-Type: application/json" \
  -d '{"hash": "a1b2c3d4e5f6...", "mechanism": "RSA_PKCS"}'
```

| Field | Required | Description |
|---|---|---|
| `hash` | Yes | Hex-encoded hash |
| `mechanism` | No | `RSA_PKCS` (default), `ECDSA` |
| `keyId` | No | Hex CKA_ID of the key |

### `POST /sign-data` — Sign Raw Data (Token Hashes)
Use when you want the token to hash + sign the data.

```bash
curl -X POST http://localhost:3000/sign-data \
  -H "Content-Type: application/json" \
  -d '{"data": "Hello World", "mechanism": "SHA256_RSA_PKCS"}'
```

| Field | Required | Description |
|---|---|---|
| `data` | Yes | Data string to sign |
| `mechanism` | No | `SHA256_RSA_PKCS` (default), `SHA1_RSA_PKCS`, `ECDSA_SHA256` |
| `keyId` | No | Hex CKA_ID of the key |

## Supported Mechanisms

| Mechanism | Type | Use Case |
|---|---|---|
| `RSA_PKCS` | Raw RSA | Sign a pre-computed hash |
| `SHA1_RSA_PKCS` | RSA + SHA-1 | Token hashes with SHA-1 |
| `SHA256_RSA_PKCS` | RSA + SHA-256 | Token hashes with SHA-256 |
| `SHA384_RSA_PKCS` | RSA + SHA-384 | Token hashes with SHA-384 |
| `SHA512_RSA_PKCS` | RSA + SHA-512 | Token hashes with SHA-512 |
| `ECDSA` | Raw ECDSA | Sign a pre-computed hash (ECC) |
| `ECDSA_SHA256` | ECDSA + SHA-256 | Token hashes with SHA-256 (ECC) |
