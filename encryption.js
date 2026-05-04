// backend/utils/encryption.js (Ya jahan aap utility functions rakhte hain)
const CryptoJS = require('crypto-js');

// Ye Render ke environment variables se aayega
const CHAT_SECRET = process.env.CHAT_SECRET
const MAGIC_WORD = process.env.MAGIC_WORD

function encryptChat(msg) {
    if (!msg) return msg;
    let cipher = CryptoJS.AES.encrypt(msg, CHAT_SECRET).toString();
    let mid = Math.floor(cipher.length / 2);
    return cipher.slice(0, mid) + MAGIC_WORD + cipher.slice(mid);
}

function decryptChat(cipherText) {
    try {
        if (!cipherText || typeof cipherText !== 'string' || !cipherText.includes(MAGIC_WORD)) {
            return cipherText;
        }
        let cleanCipher = cipherText.split(MAGIC_WORD).join("");
        let bytes = CryptoJS.AES.decrypt(cleanCipher, CHAT_SECRET);
        let originalText = bytes.toString(CryptoJS.enc.Utf8);
        return originalText ? originalText : "🔒 [Secure Zobbly Message]";
    } catch (e) {
        console.error("Zobbly Security Alert: Decryption failed!", e);
        return "🔒 [Encrypted Message]";
    }
}

module.exports = { encryptChat, decryptChat };