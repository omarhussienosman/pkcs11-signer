const pkcs11js = require("pkcs11js");
const config = require("./config");

class PKCS11Signer {
  constructor() {
    this.pkcs11 = null;
    this.session = null;
    this.slotId = null;
  }

  /**
   * Initialize PKCS#11 library and open an authenticated session.
   */
  initialize() {
    this.pkcs11 = new pkcs11js.PKCS11();
    this.pkcs11.load(config.pkcs11Library);
    this.pkcs11.C_Initialize();

    const slots = this.pkcs11.C_GetSlotList(true);
    if (slots.length === 0) {
      throw new Error("No PKCS#11 slots with tokens found");
    }

    this.slotId = slots[config.slotIndex];
    const tokenInfo = this.pkcs11.C_GetTokenInfo(this.slotId);
    console.log(`Token found: ${tokenInfo.label.trim()}`);

    this.session = this.pkcs11.C_OpenSession(
      this.slotId,
      pkcs11js.CKF_SERIAL_SESSION | pkcs11js.CKF_RW_SESSION
    );

    this.pkcs11.C_Login(this.session, pkcs11js.CKU_USER, config.tokenPin);
    console.log("Logged in to token successfully");
  }

  /**
   * List all certificates and keys available on the token.
   */
  listObjects() {
    const results = { certificates: [], privateKeys: [], publicKeys: [] };

    // Find certificates
    this.pkcs11.C_FindObjectsInit(this.session, [
      { type: pkcs11js.CKA_CLASS, value: pkcs11js.CKO_CERTIFICATE },
    ]);
    let obj = this.pkcs11.C_FindObjects(this.session);
    while (obj) {
      const label = this._getAttributeString(obj, pkcs11js.CKA_LABEL);
      const id = this._getAttributeHex(obj, pkcs11js.CKA_ID);
      results.certificates.push({ label, id });
      obj = this.pkcs11.C_FindObjects(this.session);
    }
    this.pkcs11.C_FindObjectsFinal(this.session);

    // Find private keys
    this.pkcs11.C_FindObjectsInit(this.session, [
      { type: pkcs11js.CKA_CLASS, value: pkcs11js.CKO_PRIVATE_KEY },
    ]);
    obj = this.pkcs11.C_FindObjects(this.session);
    while (obj) {
      const label = this._getAttributeString(obj, pkcs11js.CKA_LABEL);
      const id = this._getAttributeHex(obj, pkcs11js.CKA_ID);
      const keyType = this._getKeyTypeName(obj);
      results.privateKeys.push({ label, id, keyType });
      obj = this.pkcs11.C_FindObjects(this.session);
    }
    this.pkcs11.C_FindObjectsFinal(this.session);

    return results;
  }

  /**
   * Sign a raw hash using the private key on the token.
   * The hash is passed as a hex string or Buffer.
   * @param {string|Buffer} hash - The hash to sign (hex string or Buffer)
   * @param {string} [mechanism="RSA_PKCS"] - Signing mechanism
   * @param {string} [keyId] - CKA_ID of the private key (hex). Uses first key if omitted.
   * @returns {Buffer} The signature
   */
  sign(hash, mechanism = "RSA_PKCS", keyId) {
    const hashBuffer = Buffer.isBuffer(hash) ? hash : Buffer.from(hash, "hex");
    const privateKey = this._findPrivateKey(keyId);
    const mech = this._getMechanism(mechanism);

    this.pkcs11.C_SignInit(this.session, mech, privateKey);
    const signature = this.pkcs11.C_Sign(
      this.session,
      hashBuffer,
      Buffer.alloc(512)
    );

    return signature;
  }

  /**
   * Sign data with hashing done by the token (e.g., SHA256withRSA).
   * @param {string|Buffer} data - Raw data to hash and sign
   * @param {string} [mechanism="SHA256_RSA_PKCS"] - Mechanism name
   * @param {string} [keyId] - CKA_ID of the private key (hex)
   * @returns {Buffer} The signature
   */
  signData(data, mechanism = "SHA256_RSA_PKCS", keyId) {
    const dataBuffer = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
    const privateKey = this._findPrivateKey(keyId);
    const mech = this._getMechanism(mechanism);

    this.pkcs11.C_SignInit(this.session, mech, privateKey);
    this.pkcs11.C_SignUpdate(this.session, dataBuffer);
    const signature = this.pkcs11.C_SignFinal(this.session, Buffer.alloc(512));

    return signature;
  }

  /**
   * Get the certificate (DER encoded) from the token.
   * @param {string} [keyId] - CKA_ID (hex). Uses first cert if omitted.
   * @returns {Buffer} DER-encoded certificate
   */
  getCertificate(keyId) {
    this.pkcs11.C_FindObjectsInit(this.session, [
      { type: pkcs11js.CKA_CLASS, value: pkcs11js.CKO_CERTIFICATE },
      ...(keyId
        ? [{ type: pkcs11js.CKA_ID, value: Buffer.from(keyId, "hex") }]
        : []),
    ]);

    const obj = this.pkcs11.C_FindObjects(this.session);
    this.pkcs11.C_FindObjectsFinal(this.session);

    if (!obj) {
      throw new Error("No certificate found on token");
    }

    const attrs = this.pkcs11.C_GetAttributeValue(this.session, obj, [
      { type: pkcs11js.CKA_VALUE },
    ]);

    return attrs[0].value;
  }

  /**
   * Get token information.
   */
  getTokenInfo() {
    const info = this.pkcs11.C_GetTokenInfo(this.slotId);
    return {
      label: info.label.trim(),
      manufacturerID: info.manufacturerID.trim(),
      model: info.model.trim(),
      serialNumber: info.serialNumber.trim(),
    };
  }

  /**
   * Close session and finalize.
   */
  close() {
    if (this.session) {
      try {
        this.pkcs11.C_Logout(this.session);
      } catch (_) {
        // Ignore logout errors
      }
      this.pkcs11.C_CloseSession(this.session);
    }
    if (this.pkcs11) {
      this.pkcs11.C_Finalize();
    }
    this.session = null;
    this.pkcs11 = null;
    console.log("PKCS#11 session closed");
  }

  // --- Private helpers ---

  _findPrivateKey(keyId) {
    const template = [
      { type: pkcs11js.CKA_CLASS, value: pkcs11js.CKO_PRIVATE_KEY },
    ];
    if (keyId) {
      template.push({
        type: pkcs11js.CKA_ID,
        value: Buffer.from(keyId, "hex"),
      });
    }

    this.pkcs11.C_FindObjectsInit(this.session, template);
    const key = this.pkcs11.C_FindObjects(this.session);
    this.pkcs11.C_FindObjectsFinal(this.session);

    if (!key) {
      throw new Error("No private key found on token");
    }
    return key;
  }

  _getMechanism(name) {
    const mechanisms = {
      RSA_PKCS: { mechanism: pkcs11js.CKM_RSA_PKCS },
      SHA1_RSA_PKCS: { mechanism: pkcs11js.CKM_SHA1_RSA_PKCS },
      SHA256_RSA_PKCS: { mechanism: pkcs11js.CKM_SHA256_RSA_PKCS },
      SHA384_RSA_PKCS: { mechanism: pkcs11js.CKM_SHA384_RSA_PKCS },
      SHA512_RSA_PKCS: { mechanism: pkcs11js.CKM_SHA512_RSA_PKCS },
      ECDSA: { mechanism: pkcs11js.CKM_ECDSA },
      ECDSA_SHA256: { mechanism: pkcs11js.CKM_ECDSA_SHA256 },
    };

    const mech = mechanisms[name];
    if (!mech) {
      throw new Error(
        `Unknown mechanism: ${name}. Supported: ${Object.keys(mechanisms).join(", ")}`
      );
    }
    return mech;
  }

  _getAttributeString(obj, attrType) {
    try {
      const attrs = this.pkcs11.C_GetAttributeValue(this.session, obj, [
        { type: attrType },
      ]);
      return attrs[0].value.toString().trim();
    } catch (_) {
      return "";
    }
  }

  _getAttributeHex(obj, attrType) {
    try {
      const attrs = this.pkcs11.C_GetAttributeValue(this.session, obj, [
        { type: attrType },
      ]);
      return attrs[0].value.toString("hex");
    } catch (_) {
      return "";
    }
  }

  _getKeyTypeName(obj) {
    try {
      const attrs = this.pkcs11.C_GetAttributeValue(this.session, obj, [
        { type: pkcs11js.CKA_KEY_TYPE },
      ]);
      const val = attrs[0].value.readUInt32LE(0);
      const names = { 0: "RSA", 3: "EC", 16: "DH" };
      return names[val] || `UNKNOWN(${val})`;
    } catch (_) {
      return "UNKNOWN";
    }
  }
}

module.exports = PKCS11Signer;
