/**
 * PKCS#11 Configuration
 * Update the library path to match your MiniLectore driver location.
 */
module.exports = {
  // Path to the PKCS#11 DLL provided by MiniLectore
  pkcs11Library: process.env.PKCS11_LIBRARY || "C:/Program Files/MiniLectore/pkcs11.dll",

  // Token PIN (should be passed via environment variable in production)
  tokenPin: process.env.TOKEN_PIN || "1234",

  // Slot index (usually 0 for a single token)
  slotIndex: parseInt(process.env.SLOT_INDEX || "0", 10),

  // Server port
  port: parseInt(process.env.PORT || "3000", 10),
};
