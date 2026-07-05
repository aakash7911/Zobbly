const express = require("express");
const helmet = require("helmet");
const mongoSanitize = require("express-mongo-sanitize");
const xss = require("xss-clean");

const firewall = express.Router();

// 1. HTTP Security Headers
firewall.use(helmet());
firewall.use(helmet.crossOriginResourcePolicy({ policy: "cross-origin" })); // Allow images/videos to load externally if needed

// 2. Data Sanitization against NoSQL query injection
// Removes keys starting with '$' or containing '.'
firewall.use(mongoSanitize());

// 3. Data Sanitization against XSS (Cross Site Scripting)
// Cleans any malicious HTML/scripts from user input
firewall.use(xss());

// 4. Custom Bad Bot / DDOS Middleware
// Blocks common malicious user-agents automatically
firewall.use((req, res, next) => {
    const userAgent = req.headers['user-agent'] || '';
    const badBots = ['curl', 'python-requests', 'wget', 'postman', 'nmap', 'sqlmap', 'nikto'];
    
    // Check if the user agent contains any of the bad bot names
    const isBadBot = badBots.some(bot => userAgent.toLowerCase().includes(bot));
    if (isBadBot && req.path !== '/') {
        console.log(`🛡️ FIREWALL BLOCKED: Malicious Bot Detected -> ${userAgent}`);
        return res.status(403).json({ error: "Access Denied by Firewall" });
    }

    // Limit JSON payload size to prevent payload exhaustion attacks
    if (req.headers['content-length'] && parseInt(req.headers['content-length']) > 10000000) { // 10MB limit
        console.log(`🛡️ FIREWALL BLOCKED: Payload Too Large -> ${req.headers['content-length']} bytes`);
        return res.status(413).json({ error: "Payload Too Large" });
    }

    next();
});

module.exports = firewall;
