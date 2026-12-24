const CryptoJS = require('crypto-js');

const CHAT_SECRET = process.env.CHAT_SECRET || "zobbly_default_secret";

const MAGIC_WORDS = [];
let oldMagicWord = process.env.MAGIC_WORD ? process.env.MAGIC_WORD.trim() : "";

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
            // Use "-" delimiter to prevent base64 collisions (since base64 uses + and / but not -)
            result += "-" + randomWord + "-";
        }
    }
    
    return result;
}

const MAX_DECRYPT_CACHE = 3000;
const decryptCache = new Map();

function getCachedDecrypt(cipherText) {
    if (!decryptCache.has(cipherText)) return undefined;
    const val = decryptCache.get(cipherText);
    // Refresh LRU order
    decryptCache.delete(cipherText);
    decryptCache.set(cipherText, val);
    return val;
}

function setCachedDecrypt(cipherText, plainText) {
    if (decryptCache.size >= MAX_DECRYPT_CACHE) {
        const oldestKey = decryptCache.keys().next().value;
        if (oldestKey !== undefined) decryptCache.delete(oldestKey);
    }
    decryptCache.set(cipherText, plainText);
}

function evictFromDecryptCache(...cipherTexts) {
    for (const ct of cipherTexts) {
        if (ct && typeof ct === 'string') {
            decryptCache.delete(ct);
        }
    }
}

function clearDecryptCache() {
    decryptCache.clear();
}

function decryptChat(cipherText) {
    try {
        if (!cipherText || typeof cipherText !== 'string') {
            return cipherText;
        }

        const cached = getCachedDecrypt(cipherText);
        if (cached !== undefined) {
            return cached;
        }
        
        let cleanCipher = cipherText;
        
        // 1. New secure format: words are wrapped in "-"
        MAGIC_WORDS.forEach(word => {
            if (word) cleanCipher = cleanCipher.split("-" + word + "-").join("");
        });
        
        // 2. Fallbacks for old/flawed formats
        if (!cleanCipher.startsWith("U2FsdGVkX1")) {
            let fallbackCipher = cleanCipher;
            MAGIC_WORDS.forEach(word => {
                if (word) fallbackCipher = fallbackCipher.split(word).join("");
            });
            if (fallbackCipher.startsWith("U2FsdGVkX1")) {
                cleanCipher = fallbackCipher;
            } else if (oldMagicWord && cleanCipher.includes(oldMagicWord)) {
                let oldFallback = cleanCipher.split(oldMagicWord).join("");
                if (oldFallback.startsWith("U2FsdGVkX1")) {
                    cleanCipher = oldFallback;
                }
            }
        }
        
        // If it STILL doesn't start with standard AES signature, it's likely plain text or unrecoverable
        if (!cleanCipher.startsWith("U2FsdGVkX1")) {
            return cipherText;
        }
        
        let bytes = CryptoJS.AES.decrypt(cleanCipher, CHAT_SECRET);
        let originalText = bytes.toString(CryptoJS.enc.Utf8);
        const result = originalText ? originalText : "🔒 [Secure Zobbly Message]";
        setCachedDecrypt(cipherText, result);
        return result;
    } catch (e) {
        console.error("Zobbly Security Alert: Decryption failed!", e);
        return cipherText.startsWith("U2FsdGVkX1") ? "🔒 [Encrypted Message]" : cipherText;
    }
}

module.exports = { encryptChat, decryptChat, evictFromDecryptCache, clearDecryptCache };