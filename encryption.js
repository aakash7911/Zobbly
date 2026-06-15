const CryptoJS = require('crypto-js');

const CHAT_SECRET = process.env.CHAT_SECRET || "zobbly_default_secret";

const MAGIC_WORDS = [];

for (let key in process.env) {
    if (key.startsWith('MAGIC_WORD') && process.env[key]) {
        MAGIC_WORDS.push(process.env[key].trim());
    }
}

function encryptChat(msg) {
    if (!msg) return msg;
    let cipher = CryptoJS.AES.encrypt(msg, CHAT_SECRET).toString();
    
    if (MAGIC_WORDS.length === 0) return cipher;
    
    let result = "";
    let i = 0;
    
    while (i < cipher.length) {
        let step = Math.floor(Math.random() * 3) + 2; 
        
        let chunk = cipher.substring(i, i + step);
        let randomWord = MAGIC_WORDS[Math.floor(Math.random() * MAGIC_WORDS.length)];
        
        result += chunk;
        i += step;
        
        if (i < cipher.length) {
            result += randomWord;
        }
    }
    
    return result;
}

function decryptChat(cipherText) {
    try {
        if (!cipherText || typeof cipherText !== 'string') {
            return cipherText;
        }
        
        let cleanCipher = cipherText;
        
        MAGIC_WORDS.forEach(word => {
            if (word) cleanCipher = cleanCipher.split(word).join("");
        });
        
        // If the cleaned text does not start with standard AES base64 signature, it's likely plain text
        if (!cleanCipher.startsWith("U2FsdGVkX1")) {
            return cipherText;
        }
        
        let bytes = CryptoJS.AES.decrypt(cleanCipher, CHAT_SECRET);
        let originalText = bytes.toString(CryptoJS.enc.Utf8);
        return originalText ? originalText : "🔒 [Secure Zobbly Message]";
    } catch (e) {
        console.error("Zobbly Security Alert: Decryption failed!", e);
        return cipherText.startsWith("U2FsdGVkX1") ? "🔒 [Encrypted Message]" : cipherText;
    }
}

module.exports = { encryptChat, decryptChat };