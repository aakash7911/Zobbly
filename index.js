
// - FIREBASE ADMIN SETUP (Required for Push Notifications) --
const admin = require("firebase-admin");

console.log("🚀 Server Starting..."); // DEBUG

// ⚠️ IMPORTANT: Is file ko apner me rakhein
try {
    const serviceAccount = require("./zobbly-firebase-adminsdk.json");
    admin.initializeApp({
        credential: admin.credential.cert(serviceAccount)
    });
    console.log("✅ Firebase Admin Initialized Successfully");
} catch (error) {
    console.error("❌ CRITICAL ERROR: Firebase Key missing or invalid!", error.message);
    console.log("⚠️ Notification nahi jayega jab tak key fix nahi hoti.");
}

require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const axios = require("axios");
const path = require("path");
const fs = require("fs");
const CryptoJS = require("crypto-js"); // ADDED FOR ENCRYPTION
const ytdl = require("@distube/ytdl-core"); // ✅ NAYA: YouTube se direct MP4 nikalne ke liye
const firewall = require("./firewall/index");

// --- CLOUDINARY SETUP ---
const cloudinary = require('cloudinary').v2;
const { CloudinaryStorage } = require('multer-storage-cloudinary');

const app = express();

const http = require('http');
const { Server } = require('socket.io');

const zlib = require("zlib");
const server = http.createServer(app);

// Hide Express fingerprint header
app.disable("x-powered-by");

// Security headers (nosniff, HSTS, Referrer-Policy, clickjacking guard)
app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("X-Frame-Options", "SAMEORIGIN");
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    next();
});

// Zero-dependency Gzip compression for JSON responses > 1KB (70-85% smaller payloads)
app.use((req, res, next) => {
    const accept = req.headers["accept-encoding"] || "";
    if (!accept.includes("gzip")) return next();
    const origJson = res.json.bind(res);
    res.json = (data) => {
        try {
            const payload = Buffer.from(JSON.stringify(data), "utf8");
            if (payload.length < 1024 || res.headersSent) {
                return origJson(data);
            }
            zlib.gzip(payload, (err, compressed) => {
                if (err || res.headersSent) return origJson(data);
                res.setHeader("Content-Encoding", "gzip");
                res.setHeader("Content-Type", "application/json; charset=utf-8");
                res.setHeader("Vary", "Accept-Encoding");
                res.setHeader("Content-Length", compressed.length);
                return res.end(compressed);
            });
            return res;
        } catch (e) {
            return origJson(data);
        }
    };
    next();
});

// Strict origin allowlist: only the official frontend URL (plus optional FRONTEND_URL env var)
const ALLOWED_ORIGINS = [
    "https://zobbly-frented.vercel.app",
    ...(process.env.FRONTEND_URL ? process.env.FRONTEND_URL.split(",").map(s => s.trim().replace(/\/+$/, "")).filter(Boolean) : [])
];
const corsOriginCheck = (origin, callback) => {
    // Allow requests without an Origin header (native Android app / Render health checks)
    if (!origin) return callback(null, true);
    const normalized = origin.replace(/\/+$/, "");
    if (ALLOWED_ORIGINS.includes(normalized)) {
        return callback(null, true);
    }
    return callback(new Error("Not allowed by CORS"), false);
};

const io = new Server(server, {
    pingInterval: 600000, // 10 minutes ping interval
    pingTimeout: 600000,  // 10 minutes timeout
    cors: {
        origin: corsOriginCheck,
        methods: ["GET", "POST"]
    }
});

const userSockets = new Map();

// Require valid JWT on every Socket.IO connection (prevents impersonating another userId)
io.use((socket, next) => {
    try {
        const token = socket.handshake && socket.handshake.auth && socket.handshake.auth.token;
        if (!token || typeof token !== "string") return next(new Error("Unauthorized"));
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (!decoded || !decoded.id) return next(new Error("Unauthorized"));
        socket.userId = String(decoded.id);
        next();
    } catch (err) {
        next(new Error("Unauthorized"));
    }
});

io.on('connection', (socket) => {
    if (socket.userId) {
        userSockets.set(socket.userId, socket.id);
        console.log(`🔌 User connected to Socket: ${socket.userId}`);
    }
    // Keep 'register' listener as a safe no-op so old clients don't error, while ignoring spoofed IDs
    socket.on('register', () => {});

    socket.on("disconnect", async () => {
        console.log(`User disconnected: ${socket.id}`);
        // Remove the disconnected socket
        for (let [userId, socketId] of userSockets.entries()) {
            if (socketId === socket.id) {
                userSockets.delete(userId);
                // Update database so they appear offline instantly (Offset by 10 mins to bypass frontend thresholds)
                try {
                    const User = mongoose.model('User');
                    await User.findByIdAndUpdate(userId, { lastActive: new Date(Date.now() - 600000) }); 
                } catch (err) {
                    console.error("Error updating offline status:", err);
                }
                break;
            }
        }
    });
});

app.use((req, res, next) => {
    req.io = io;
    req.userSockets = userSockets;
    next();
});
app.use(cors({
    origin: corsOriginCheck,
    methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "x-auth-token"]
}));

app.use(firewall);
app.use(express.json({ limit: '2mb' }));
app.set('trust proxy', 1); // Trust Render reverse proxy for rate limiter
const PORT = process.env.PORT || 5000;

// Base Route
app.get('/', (req, res) => {
    console.log("🔍 Health Check Ping Recieved");
    res.send("Hello! Server is Running (Zobbly Ultimate v5 - Production Verified & Secure)");
});

// ===================================================================
// 🔐 ZOBBLY HEAVY ENCRYPTION / DECRYPTION LOGIC (Backend Side)
// ===================================================================
const { encryptChat, decryptChat, evictFromDecryptCache } = require('./encryption.js');
// ===================================================================

// ===================================================================
// ☁️ MULTI-CLOUDINARY SETUP (For Unlimited Free Storage)
// ===================================================================
const uploadMiddlewares = [];

function setupCloudinaryAccount(cloudName, apiKey, apiSecret) {
    if (!cloudName || !apiKey || !apiSecret) return;

    // Yahan pe config change ho jayegi har baar
    cloudinary.config({ cloud_name: cloudName, api_key: apiKey, api_secret: apiSecret });

    const storage = new CloudinaryStorage({
        cloudinary: cloudinary,
        params: {
            folder: 'zobbly_uploads',
            allowed_formats: ['jpg', 'png', 'jpeg', 'mp4', 'mov', 'webm', 'pdf'],
            resource_type: 'auto'
        },
    });

    uploadMiddlewares.push(multer({ storage, limits: { fileSize: 50 * 1024 * 1024, files: 10 } }));
    console.log(`✅ Cloudinary Configured for Cloud: ${cloudName}`);
}

// Account 1 (Main - Jo pehle tha)
setupCloudinaryAccount(process.env.CLOUDINARY_CLOUD_NAME, process.env.CLOUDINARY_API_KEY, process.env.CLOUDINARY_API_SECRET);
// Account 2 (Extra Storage - Apne .env me add kar lena)
setupCloudinaryAccount(process.env.CLOUDINARY_CLOUD_NAME_2, process.env.CLOUDINARY_API_KEY_2, process.env.CLOUDINARY_API_SECRET_2);
// Account 3 (Extra Storage - Apne .env me add kar lena)
setupCloudinaryAccount(process.env.CLOUDINARY_CLOUD_NAME_3, process.env.CLOUDINARY_API_KEY_3, process.env.CLOUDINARY_API_SECRET_3);

// Agar koi bhi cloudinary nahi set kiya toh error se bachne ke liye fallback
if (uploadMiddlewares.length === 0) {
    console.log("⚠️ No Cloudinary setup found. Using local memory fallback.");
    uploadMiddlewares.push(multer({ dest: 'uploads/', limits: { fileSize: 50 * 1024 * 1024, files: 10 } }));
}

// Ye function randomly decide karega ki photo/video kis account me jayegi
const getUploadMiddleware = (fieldName) => {
    return (req, res, next) => {
        const randomIndex = Math.floor(Math.random() * uploadMiddlewares.length);
        uploadMiddlewares[randomIndex].single(fieldName)(req, res, next);
    };
};

const getUploadArrayMiddleware = (fieldName, maxCount) => {
    return (req, res, next) => {
        const randomIndex = Math.floor(Math.random() * uploadMiddlewares.length);
        // Use .any() instead of .array() to accept both 'postImage' and 'postImages' fields
        uploadMiddlewares[randomIndex].any()(req, res, next);
    };
};
// ===================================================================

// ------------------- MIDDLEWARE -------------------
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ limit: '2mb', extended: true }));
// Duplicate open CORS middleware removed; strict corsOriginCheck is applied above.

// --- 🛡️ SECURITY & RATE LIMITING ---
const rateLimit = require('express-rate-limit');

// Global NoSQL operator injection guard (blocks $-prefixed keys in body/query)
const hasNoSqlOp = (o) => !!o && typeof o === 'object' &&
    Object.entries(o).some(([k, v]) => k.startsWith('$') || hasNoSqlOp(v));
app.use((req, res, next) => {
    if (hasNoSqlOp(req.body) || hasNoSqlOp(req.query)) {
        return res.status(400).json({ error: "Invalid request" });
    }
    next();
});

// 1. General API Limiter (Prevents DDoS & Brute Force)
const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 300, // Limit each IP to 300 requests per 15 mins
    message: { error: "Too many requests from this IP. Please try again after 15 minutes." }
});
app.use('/api/', apiLimiter);

// 2. Strict OTP Route Limiter (Prevents OTP Spamming via bot networks)
const otpLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, // 1 hour
    max: 5, // Limit each IP to 5 OTP requests per hour
    message: { error: "Too many OTP requests from this IP. Try again after an hour." }
});

// 3. Strict Upload & Post Creation Limiter (Stops rapid video/photo/file spam)
const uploadLimiter = rateLimit({
    windowMs: 5 * 60 * 1000, // 5 minutes
    max: 15, // Max 15 uploads/posts per 5 mins per IP
    message: { error: "Bahut jaldi-jaldi upload ho raha hai. 5 minute baad koshish karein." }
});
app.use('/api/posts/create', uploadLimiter);
app.use('/api/messages/upload', uploadLimiter);
app.use('/api/user/upload-photo', uploadLimiter);

// 4. Auth & Search Limiters (Stops brute-force & scraping bots)
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 25,
    message: { error: "Too many auth attempts. Please wait 15 minutes." }
});
app.use('/api/login', authLimiter);
app.use('/api/register', authLimiter);
app.use('/api/verify-otp', authLimiter);

const searchLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 40,
    message: { error: "Search limit reached. Slow down a bit." }
});
app.use('/api/search', searchLimiter);

// 5. Lightweight Bot Burst Detector & Temp Auto-Ban (15 mins)
const botBurstMap = new Map();
const botBanMap = new Map();
const BOT_WINDOW_MS = 10 * 1000;      // 10 second window
const BOT_MAX_BURST = 60;             // >60 API reqs in 10s = bot flood
const BOT_BAN_MS = 15 * 60 * 1000;    // 15 minute temp block

function botShield(req, res, next) {
    const ip = (req.headers['x-forwarded-for'] || req.ip || 'unknown').toString().split(',')[0].trim();
    const now = Date.now();

    // Check active temporary ban
    const banUntil = botBanMap.get(ip);
    if (banUntil) {
        if (now < banUntil) {
            return res.status(429).json({ error: "Suspicious bot activity detected. Temporarily blocked for 15 minutes." });
        }
        botBanMap.delete(ip);
    }

    // Track burst count per IP
    let entry = botBurstMap.get(ip);
    if (!entry || now - entry.start > BOT_WINDOW_MS) {
        entry = { count: 1, start: now };
        botBurstMap.set(ip, entry);
    } else {
        entry.count++;
        if (entry.count > BOT_MAX_BURST) {
            botBanMap.set(ip, now + BOT_BAN_MS);
            botBurstMap.delete(ip);
            console.warn(`🛡️ BotShield temp-banned IP: ${ip}`);
            return res.status(429).json({ error: "Suspicious bot activity detected. Temporarily blocked for 15 minutes." });
        }
    }

    // Periodically trim maps so memory never grows unbounded
    if (botBurstMap.size > 5000) {
        for (const [k, v] of botBurstMap.entries()) {
            if (now - v.start > BOT_WINDOW_MS) botBurstMap.delete(k);
        }
    }
    next();
}
app.use('/api/', botShield);

// ------------------- DATABASE CONNECT -------------------
console.log("⏳ Connecting to MongoDB...");
mongoose.connect(process.env.MONGO_URI)
    .then(() => console.log("✅ MongoDB Connected Successfully"))
    .catch((err) => console.error("❌ MongoDB Connection Error:", err));

// --- URL HELPER ---
const formatUrl = (url) => {
    if (!url || url === "") return "";
    if (url.startsWith("http")) return url;
    return `https://zobbly.onrender.com${url.startsWith('/') ? '' : '/'}${url}`;
};

// ======================= MIDDLEWARE =======================
const lastActiveUpdateMap = new Map();
const verifyToken = async (req, res, next) => {
    const token = req.header("x-auth-token");
    if (!token) {
        console.log("⚠️ Access Denied: No Token Provided for route:", req.originalUrl);
        return res.status(401).json({ error: "Access Denied" });
    }
    try {
        const verified = jwt.verify(token, process.env.JWT_SECRET);
        const u = await User.findById(verified.id).select("tokenVersion").lean();
        if (!u) return res.status(401).json({ error: "Invalid Token" });
        const currentTv = u.tokenVersion || 0;
        if ((verified.tv || 0) !== currentTv) {
            return res.status(401).json({ error: "Session expired. Please login again." });
        }
        req.user = verified;
        // Throttle Last Active DB write (at most once per 30s per user)
        const now = Date.now();
        const lastWrite = lastActiveUpdateMap.get(verified.id) || 0;
        if (now - lastWrite > 30000) {
            lastActiveUpdateMap.set(verified.id, now);
            User.findByIdAndUpdate(verified.id, { lastActive: new Date(now) }).exec();
        }
        next();
    } catch (err) {
        console.log("❌ Invalid Token Attempt:", err.message);
        res.status(400).json({ error: "Invalid Token" });
    }
};

// ======================= SCHEMAS =======================
const userSchema = new mongoose.Schema({
    name: { type: String, required: true },
    username: { type: String, unique: true, trim: true, lowercase: true },
    email: { type: String, unique: true, required: true },
    password: { type: String, required: true },
    fcmToken: { type: String },
    headline: { type: String, default: "Zobbly User" },
    photo: { type: String, default: "" },
    country: { type: String, default: "India" },
    language: { type: String, default: "en" },
    otp: { type: String }, otpExpires: { type: Date },
    tokenVersion: { type: Number, default: 0 },
    experience: [{ company: String, role: String, year: String }],
    reportCount: { type: Number, default: 0 },
    reportedBy: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
    blockedUsers: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
    followers: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
    following: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
    savedClasses: [{ type: mongoose.Schema.Types.ObjectId, ref: "Post" }],
    playlists: [{
        name: { type: String, required: true },
        posts: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Post' }]
    }],
    lastActive: { type: Date, default: Date.now },
    reelShareFreq: { type: Map, of: Number, default: {} }
}, { timestamps: true });

userSchema.index({ lastActive: -1 });
const User = mongoose.model("User", userSchema);

const otpSchema = new mongoose.Schema({
    email: { type: String, required: true },
    otp: { type: String, required: true },
    createdAt: { type: Date, default: Date.now, expires: 600 }
});
const Otp = mongoose.model("Otp", otpSchema);

const notificationSchema = new mongoose.Schema({
    recipient: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    sender: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    type: { type: String, required: true },
    message: { type: String },
    relatedId: { type: String },
    isRead: { type: Boolean, default: false }
}, { timestamps: true });

notificationSchema.index({ recipient: 1, createdAt: -1 });
notificationSchema.index({ relatedId: 1 });
const Notification = mongoose.model("Notification", notificationSchema);

const postSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    content: { type: String, required: true },
    image: { type: String },
    images: { type: [String], default: [] },
    video: { type: String },
    likes: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
    comments: [{
        userId: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
        userName: String,
        text: String,
        createdAt: { type: Date, default: Date.now }
    }],
    reportedBy: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
    views: { type: Number, default: 0 },
    category: { type: String, default: 'general' },
    keywords: [{ type: String }],
    link: { type: String },
    videoTitle: { type: String },
    videoTags: [{ type: String }]
}, { timestamps: true });

postSchema.index({ createdAt: -1 });
postSchema.index({ userId: 1, createdAt: -1 });
postSchema.index({ category: 1, createdAt: -1 });
postSchema.index({ keywords: 1, createdAt: -1 });
const Post = mongoose.model("Post", postSchema);

const messageSchema = new mongoose.Schema({
    senderId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    receiverId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    content: { type: String },
    type: { type: String, default: "text" },
    fileUrl: { type: String },
    reaction: { type: String, default: "" },
    timestamp: { type: Date, default: Date.now }
}, { timestamps: true });

messageSchema.index({ senderId: 1, receiverId: 1, timestamp: 1 });
messageSchema.index({ receiverId: 1, senderId: 1, timestamp: 1 });
messageSchema.index({ timestamp: -1 });
const Message = mongoose.model("Message", messageSchema);

// --- OTP RATE LIMIT SCHEMA (Daily Email Tracking) ---
const otpLimitSchema = new mongoose.Schema({
    email: { type: String, required: true },
    count: { type: Number, default: 1 },
    date: { type: String, required: true }
});
const OtpLimit = mongoose.model("OtpLimit", otpLimitSchema);

// --- LOGIN ATTEMPT SCHEMA (Block after 5 failed tries) ---
const loginAttemptSchema = new mongoose.Schema({
    email: { type: String, required: true, unique: true },
    attempts: { type: Number, default: 0 },
    lockUntil: { type: Date }
});
const LoginAttempt = mongoose.model("LoginAttempt", loginAttemptSchema);

// --- OTP ATTEMPT SCHEMA (Block after 10 failed tries) ---
const otpAttemptSchema = new mongoose.Schema({
    email: { type: String, required: true, unique: true },
    attempts: { type: Number, default: 0 },
    lockUntil: { type: Date }
});
const OtpAttempt = mongoose.model("OtpAttempt", otpAttemptSchema);

// --- 🔥 SMART PUSH NOTIFICATION HELPER (Updated for New Android Versions) ---
const sendPushNotification = async (receiverId, bodyText, type, senderData, relatedId = "", postImage = "") => {
    console.log(`🔔 Preparing Notification for UserID: ${receiverId}`); // DEBUG
    try {
        const receiver = await User.findById(receiverId);

        if (!receiver) {
            console.log("❌ Notification Failed: Receiver not found in DB");
            return;
        }
        if (!receiver.fcmToken) {
            console.log(`⚠️ Notification Skipped: No FCM Token for ${receiver.name}`);
            return;
        }

        // --- LIVE ONLINE STATUS CHECK ---
        // If the user has an active socket connection, they have the app OPEN.
        const isOnline = typeof userSockets !== 'undefined' && userSockets.has(receiverId.toString());
        if (isOnline) {
            console.log(`⚠️ Notification Skipped: ${receiver.name} is currently LIVE in the app.`);
            return;
        }

        let senderName = "Zobbly User";
        if (senderData && senderData.name) {
            senderName = decryptChat(senderData.name) || "Zobbly User";
        }
        let senderPhotoUrl = formatUrl(senderData.photo);
        if (senderPhotoUrl === "") senderPhotoUrl = null;

        let bigPictureUrl = postImage ? formatUrl(postImage) : senderPhotoUrl;
        if (bigPictureUrl === "") bigPictureUrl = null;

        let title = "Zobbly";
        if (type === 'follow') title = "New Follower";
        if (type === 'like') title = "New Like";
        if (type === 'comment') title = "New Comment";
        if (type === 'message') title = senderName;
        if (type === 'post') title = `New Post from ${senderName}`;

        let replyToken = "";
        if (type === 'message') {
            replyToken = jwt.sign({ id: receiverId.toString() }, process.env.JWT_SECRET, { expiresIn: "24h" });
        }

        console.log(`📤 Sending FCM to Token: ${receiver.fcmToken.substring(0, 15)}...`); // DEBUG

       const payload = {
            data: { 
                title,
                body: bodyText,
                type, 
                relatedId: relatedId ? relatedId.toString() : "", 
                senderName: senderName || "",
                senderId: (senderData && senderData._id) ? senderData._id.toString() : "",
                senderImage: senderPhotoUrl || "",
                postImage: (postImage && postImage !== "") ? formatUrl(postImage) : "",
                replyToken,
                click_action: "FLUTTER_NOTIFICATION_CLICK" 
            },
            notification: {
                title: title,
                body: bodyText
            },
            android: {
                priority: 'high'
            }
        };

        if (bigPictureUrl && bigPictureUrl.startsWith("http") && type !== 'message') {
            payload.notification.image = bigPictureUrl;
            payload.android.notification = { imageUrl: bigPictureUrl }; 
        }

        const response = await admin.messaging().send({ token: receiver.fcmToken, ...payload });
        console.log(`✅ Notification Sent Successfully! MessageID: ${response}`);
    } catch (error) {
        console.error("❌ Notification Sending Failed:", error);
        if (error.code === 'messaging/registration-token-not-registered') {
            console.log("⚠️ Token Invalid/Expired. User needs to re-login.");
        }
    }
};

// ======================= API ROUTES =======================

// Save FCM Token
app.put("/api/user/fcm-token", verifyToken, async (req, res) => {
    console.log("📥 Token Update Request Recieved"); // DEBUG
    try {
        const { fcmToken } = req.body;
        if (!fcmToken) {
            console.log("❌ Token Update Failed: No Token in Body");
            return res.status(400).json({ error: "Token required" });
        }
        // Remove this token from any other accounts to prevent overlapping notifications
        await User.updateMany(
            { fcmToken: fcmToken, _id: { $ne: req.user.id } },
            { $unset: { fcmToken: "" } }
        );
        await User.findByIdAndUpdate(req.user.id, { fcmToken: fcmToken });
        console.log(`✅ FCM Token Updated for UserID: ${req.user.id}`);
        res.json({ message: "Token Updated" });
    } catch (err) {
        console.error("❌ Token Update Error:", err);
        res.status(500).json({ error: "Error" });
    }
});

// ✅ REGISTER ROUTE
app.post("/api/register", async (req, res) => {
    console.log("📥 Register Request:", req.body.email); // DEBUG
    try {
        const { name, email, password, username, country, language, otp } = req.body;
        if (!otp) return res.status(400).json({ error: "OTP Required" });

        // --- BACKEND VALIDATIONS (To prevent long strings) ---
        if (name && name.length > 30) {
            return res.status(400).json({ error: "Name cannot exceed 30 characters" });
        }
        
        const allowedCountries = ['India', 'USA', 'UK', 'Canada', 'Other'];
        if (country && !allowedCountries.includes(country)) {
            return res.status(400).json({ error: "Invalid country selected" });
        }

        let attempt = await OtpAttempt.findOne({ email });
        if (attempt && attempt.lockUntil && attempt.lockUntil > Date.now()) {
            return res.status(403).json({ error: "You are blocked for 24 hours due to too many incorrect OTP attempts." });
        }

        const validOtp = await Otp.findOne({ email });
        if (!validOtp || validOtp.otp !== otp) {
            if (!attempt) {
                attempt = new OtpAttempt({ email, attempts: 1 });
            } else {
                attempt.attempts += 1;
                if (attempt.attempts >= 10) {
                    attempt.lockUntil = new Date(Date.now() + 24 * 60 * 60 * 1000); // Lock for 24 hours
                }
            }
            await attempt.save();
            console.log("❌ Register Failed: Invalid OTP");
            return res.status(400).json({ error: "Invalid OTP" });
        }
        await OtpAttempt.deleteOne({ email });

        const finalUsername = username || email.split('@')[0] + Math.floor(Math.random() * 1000);
        if (await User.findOne({ $or: [{ email }, { username: finalUsername }] })) {
            console.log("❌ Register Failed: User Exists");
            return res.status(400).json({ error: "User Exists" });
        }

        const hash = await bcrypt.hash(password, 10);
        await new User({ name: encryptChat(name), email, password: hash, username: finalUsername, country: encryptChat(country), language }).save();
        await Otp.deleteOne({ email });
        console.log("✅ User Registered Successfully:", email);
        res.json({ message: "Registered Successfully" });
    } catch (err) {
        console.error("❌ Register Error:", err);
        res.status(500).json({ error: "Server Error" });
    }
});

// ✅ LOGIN ROUTE
app.post("/api/login", async (req, res) => {
    console.log("📥 Login Attempt:", req.body.email); // DEBUG
    try {
        const { email, password } = req.body;
        
        // --- 🔒 CHECK LOGIN ATTEMPTS ---
        let attempt = await LoginAttempt.findOne({ email });
        if (attempt && attempt.lockUntil && attempt.lockUntil > new Date()) {
            console.log(`❌ Login Blocked for ${email}. Locked until ${attempt.lockUntil}`);
            return res.status(429).json({ error: "Aapne 5 baar galat password/email dala hai. Kripya 24 ghante baad koshish karein." });
        }

        const user = await User.findOne({ email });
        if (!user || !(await bcrypt.compare(password, user.password))) {
            console.log("❌ Login Failed: Incorrect Credentials");
            
            // --- ⚠️ INCREMENT FAILED ATTEMPTS ---
            if (!attempt) {
                attempt = new LoginAttempt({ email, attempts: 1 });
            } else {
                attempt.attempts += 1;
            }

            if (attempt.attempts >= 5) {
                // Lock for 24 hours
                attempt.lockUntil = new Date(Date.now() + 24 * 60 * 60 * 1000);
            }
            await attempt.save();

            let errorMsg = "Invalid Credentials";
            if (attempt.attempts >= 5) {
                errorMsg = "Aapne 5 baar galat password/email dala hai. Kripya 24 ghante baad koshish karein.";
                return res.status(429).json({ error: errorMsg });
            } else {
                errorMsg = `Invalid Credentials. Warning: ${5 - attempt.attempts} attempts left before 24-hour block.`;
                return res.status(400).json({ error: errorMsg });
            }
        }

        // --- ✅ SUCCESS: RESET ATTEMPTS ---
        if (attempt) {
            await LoginAttempt.deleteOne({ email });
        }

        const token = jwt.sign({ id: user._id, tv: user.tokenVersion || 0 }, process.env.JWT_SECRET);
        console.log("✅ Login Success:", decryptChat(user.name));
        res.json({ token, user: { _id: user._id, name: decryptChat(user.name), username: user.username, email: user.email, photo: user.photo, country: decryptChat(user.country), blockedUsers: user.blockedUsers } });
    } catch (err) {
        console.error("❌ Login Error:", err);
        res.status(500).json({ error: "Server Error" });
    }
});

// ✅ SEND OTP ROUTE
app.post("/api/send-otp", otpLimiter, async (req, res) => {
    console.log("📥 Sending OTP to:", req.body.email); // DEBUG
    try {
        const { email, type } = req.body;

        // 🔒 STRICT DAILY OTP LIMIT CHECK (Max 5 per day)
        const today = new Date().toISOString().split('T')[0];
        let dailyLimit = await OtpLimit.findOne({ email, date: today });
        
        if (dailyLimit) {
            if (dailyLimit.count >= 5) {
                console.log(`❌ OTP Blocked: Daily limit reached for ${email}`);
                return res.status(429).json({ error: "Daily limit reached. You can only request 5 OTPs per day." });
            }
            dailyLimit.count += 1;
            await dailyLimit.save();
        } else {
            await new OtpLimit({ email, count: 1, date: today }).save();
        }
        const otpCode = Math.floor(100000 + Math.random() * 900000).toString();

        if (type === 'register') {
            const exists = await User.findOne({ email });
            if (exists) return res.status(400).json({ error: "User already registered" });
            await Otp.findOneAndUpdate({ email }, { otp: otpCode }, { upsert: true, new: true });
        } else {
            const user = await User.findOne({ email });
            if (!user) return res.status(404).json({ error: "User not found" });
            user.otp = otpCode; user.otpExpires = Date.now() + 600000;
            await user.save();
        }

        await axios.post("https://api.brevo.com/v3/smtp/email", {
            sender: { name: "Zobbly", email: process.env.SENDER_EMAIL },
            to: [{ email: email }],
            subject: "Verification Code",
            htmlContent: `
                <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #e0e0e0; border-radius: 10px; background-color: #ffffff;">
                    <div style="text-align: center; margin-bottom: 20px;">
                        <h1 style="color: #6C63FF; margin: 0;">Zobbly</h1>
                    </div>
                    <div style="background-color: #f9f9f9; padding: 20px; border-radius: 8px; text-align: center;">
                        <h2 style="color: #333333; margin-top: 0;">Verify Your Account</h2>
                        <p style="color: #666666; font-size: 16px;">Please use the following verification code to complete your process. This code is valid for 10 minutes.</p>
                        <div style="margin: 30px 0;">
                            <span style="font-size: 32px; font-weight: bold; letter-spacing: 5px; color: #6C63FF; background: #e8e6ff; padding: 10px 20px; border-radius: 5px;">${otpCode}</span>
                        </div>
                        <p style="color: #999999; font-size: 14px; margin-bottom: 0;">If you didn't request this code, you can safely ignore this email.</p>
                    </div>
                    <div style="margin-top: 20px; border-top: 1px solid #eeeeee; padding-top: 15px; text-align: justify;">
                        <p style="color: #aaaaaa; font-size: 12px; line-height: 1.5; margin: 0;">
                            <strong>Terms & Conditions:</strong><br>
                            This OTP is confidential. Zobbly or its representatives will never ask you for this code. Do not share it with anyone. By using our services, you agree to our Terms of Service and Privacy Policy. This is an automatically generated email, please do not reply.
                        </p>
                    </div>
                </div>
            `
        }, { headers: { "api-key": process.env.BREVO_API_KEY, "content-type": "application/json" } });

        console.log("✅ OTP Email Sent Successfully");
        res.json({ message: "OTP Sent" });
    } catch (err) {
        console.error("❌ OTP Send Error:", err.message);
        res.status(500).json({ error: "Email failed" });
    }
});

// ✅ VERIFY OTP
app.post("/api/verify-otp", async (req, res) => {
    try {
        const { email, otp } = req.body;
        
        let attempt = await OtpAttempt.findOne({ email });
        if (attempt && attempt.lockUntil && attempt.lockUntil > Date.now()) {
            return res.status(403).json({ error: "You are blocked for 24 hours due to too many incorrect OTP attempts." });
        }

        const tempOtp = await Otp.findOne({ email });
        if (tempOtp && tempOtp.otp === otp) {
            await OtpAttempt.deleteOne({ email });
            return res.json({ message: "Verified" });
        }

        const user = await User.findOne({ email });
        if (user && String(user.otp) === String(otp)) {
            await OtpAttempt.deleteOne({ email });
            return res.json({ message: "Verified" });
        }

        if (!attempt) {
            attempt = new OtpAttempt({ email, attempts: 1 });
        } else {
            attempt.attempts += 1;
            if (attempt.attempts >= 10) {
                attempt.lockUntil = new Date(Date.now() + 24 * 60 * 60 * 1000); // Lock for 24 hours
            }
        }
        await attempt.save();

        return res.status(400).json({ error: "Invalid OTP" });
    } catch (err) { res.status(500).json({ error: "Server Error" }); }
});

app.post("/api/reset-password", async (req, res) => {
    try {
        const str = (v) => (typeof v === 'string' ? v.trim() : '');
        const email = str(req.body.email);
        const newPassword = typeof req.body.newPassword === 'string' ? req.body.newPassword : '';
        const otp = str(req.body.otp);
        if (!email || !newPassword || newPassword.length < 6) {
            return res.status(400).json({ error: "Email and password (min 6 chars) are required" });
        }
        if (!otp) {
            return res.status(403).json({ error: "OTP verification required" });
        }
        const attempt = await OtpAttempt.findOne({ email });
        if (attempt && attempt.lockUntil && attempt.lockUntil > new Date()) {
            return res.status(403).json({ error: "Too many attempts. Try again later." });
        }
        const user = await User.findOne({ email });
        if (!user) return res.status(404).json({ error: "User not found" });

        const tempOtp = await Otp.findOne({ email });
        const validTemp = tempOtp && String(tempOtp.otp) === otp;
        const validUser = user.otp && String(user.otp) === otp && (!user.otpExpires || user.otpExpires > new Date());
        if (!validTemp && !validUser) {
            const x = await OtpAttempt.findOneAndUpdate({ email }, { $inc: { attempts: 1 } }, { upsert: true, new: true });
            if (x.attempts >= 10) await OtpAttempt.updateOne({ email }, { lockUntil: new Date(Date.now() + 864e5) });
            return res.status(403).json({ error: "Invalid or expired OTP" });
        }

        user.password = await bcrypt.hash(newPassword, 10);
        user.tokenVersion = (user.tokenVersion || 0) + 1;
        user.otp = undefined;
        user.otpExpires = undefined;
        await user.save();
        if (tempOtp) await Otp.deleteOne({ email });
        await OtpAttempt.deleteOne({ email });
        res.json({ message: "Updated" });
    } catch (err) { res.status(500).json({ error: "Server Error" }); }
});

// --- USER & PROFILE ROUTES ---

app.delete("/api/user/delete", verifyToken, async (req, res) => {
    try {
        const userIdString = req.user.id;
        const userObjId = new mongoose.Types.ObjectId(userIdString);
        const userDoc = await User.findById(userObjId).select("email name headline country").lean();

        // Collect user's posts to cascade-delete references everywhere
        const userPosts = await Post.find({ userId: userObjId }).select("_id content comments").lean();
        const postIds = userPosts.map(p => p._id);
        const postIdStrings = postIds.map(id => id.toString());

        // Evict decrypted strings from memory cache
        if (userDoc) {
            evictFromDecryptCache(userDoc.name, userDoc.headline, userDoc.country);
        }
        userPosts.forEach(p => {
            evictFromDecryptCache(p.content);
            if (Array.isArray(p.comments)) {
                p.comments.forEach(c => evictFromDecryptCache(c.text, c.userName));
            }
        });
        
        // 1. Remove user from followers, following, blockedUsers, reportedBy, and deleted posts from savedClasses/playlists
        await User.updateMany(
            { $or: [{ followers: userObjId }, { following: userObjId }, { blockedUsers: userObjId }, { reportedBy: userObjId }] },
            { $pull: { followers: userObjId, following: userObjId, blockedUsers: userObjId, reportedBy: userObjId } }
        );
        if (postIds.length > 0) {
            await User.updateMany(
                { $or: [{ savedClasses: { $in: postIds } }, { "playlists.posts": { $in: postIds } }] },
                { $pull: { savedClasses: { $in: postIds }, "playlists.$[].posts": { $in: postIds } } }
            );
            await User.updateMany(
                { "playlists.posts": { $size: 0 } },
                { $pull: { playlists: { posts: { $size: 0 } } } }
            );
        }

        // 2. Delete all posts by the user
        await Post.deleteMany({ userId: userObjId });

        // 3. Remove user's likes & reports from all posts
        await Post.updateMany(
            { $or: [{ likes: userObjId }, { reportedBy: userObjId }] },
            { $pull: { likes: userObjId, reportedBy: userObjId } }
        );

        // 4. Remove user's comments from all posts
        await Post.updateMany(
            { "comments.userId": userObjId },
            { $pull: { comments: { userId: userObjId } } }
        );

        // 5. Evict and delete all messages sent or received by the user
        const userMsgs = await Message.find({
            $or: [{ senderId: userObjId }, { receiverId: userObjId }]
        }).select("content fileUrl").lean();
        userMsgs.forEach(m => evictFromDecryptCache(m.content, m.fileUrl));
        await Message.deleteMany({
            $or: [{ senderId: userObjId }, { receiverId: userObjId }]
        });

        // 6. Delete all notifications sent or received by the user or referencing deleted posts
        const notifFilter = [{ sender: userObjId }, { recipient: userObjId }];
        if (postIdStrings.length > 0) {
            notifFilter.push({ relatedId: { $in: postIdStrings } });
        }
        await Notification.deleteMany({ $or: notifFilter });

        // 7. Clean up auth/OTP records for this email
        if (userDoc && userDoc.email) {
            await Promise.all([
                Otp.deleteMany({ email: userDoc.email }),
                OtpLimit.deleteMany({ email: userDoc.email }),
                LoginAttempt.deleteMany({ email: userDoc.email }),
                OtpAttempt.deleteMany({ email: userDoc.email })
            ]);
        }

        // 8. Finally, delete the user account and tracking map entry
        lastActiveUpdateMap.delete(userIdString);
        await User.findByIdAndDelete(userObjId);

        if (req.io && postIdStrings.length > 0) {
            postIdStrings.forEach(pid => req.io.emit("postDeleted", { postId: pid }));
        }

        res.json({ message: "Account and all associated data deleted successfully." });
    } catch (err) {
        console.error("❌ Delete Account Error:", err);
        res.status(500).json({ error: "Failed to delete account" });
    }
});

// Lightweight online/last-active status endpoint (avoids loading all posts every poll)
app.get("/api/user/status/:id", async (req, res) => {
    try {
        const targetId = req.params.id;
        const isOnline = !!(req.userSockets && req.userSockets.has(targetId));
        const user = await User.findById(targetId).select("lastActive").lean();
        if (!user) return res.status(404).json({ error: "User not found" });
        res.json({ lastActive: user.lastActive, isOnline });
    } catch (err) {
        res.status(500).json({ error: "Error" });
    }
});
// 1. Update share frequency
app.post('/api/user/update-share-freq', verifyToken, async (req, res) => {
    try {
        const userId = req.user.id;
        const { targetUserId } = req.body;
        const user = await User.findById(userId);
        if (!user) return res.status(404).json({ success: false, message: "User not found" });
        if (!user.reelShareFreq) {
            user.reelShareFreq = new Map();
        }
        const currentCount = user.reelShareFreq.get(targetUserId) || 0;
        user.reelShareFreq.set(targetUserId, currentCount + 1);
        await user.save();
        res.json({ success: true, message: "Frequency updated" });
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

// 2. Get share frequency
app.get('/api/user/get-share-freq', verifyToken, async (req, res) => {
    try {
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ success: false, message: "User not found" });
        res.json({ success: true, data: user.reelShareFreq || {} });
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

app.get("/api/user/profile/:id", async (req, res) => {
    try {
        const user = await User.findById(req.params.id)
            .select("-password -otp -otpExpires -fcmToken -email -failedLoginAttempts -lockUntil -otpAttempts -otpLockUntil -reportedBy -reportCount -reelShareFreq -playlists -savedClasses")
            .lean();
        if (!user) return res.status(404).json({ error: "User not found" });
        user.name = decryptChat(user.name);
        user.headline = decryptChat(user.headline);
        user.country = decryptChat(user.country);

        const posts = await Post.find({ userId: req.params.id })
            .populate("userId", "name photo")
            .populate("comments.userId", "name photo username")
            .sort({ createdAt: -1 })
            .lean();

        posts.forEach(p => {
            if (p.content) p.content = decryptChat(p.content);
            if (p.userId && p.userId.name) p.userId.name = decryptChat(p.userId.name);
            if (p.comments) {
                p.comments.forEach(c => {
                    if (c.text) c.text = decryptChat(c.text);
                    if (c.userId && c.userId.name) c.userId.name = decryptChat(c.userId.name);
                    if (c.userName) c.userName = decryptChat(c.userName);
                });
            }
        });

        res.json({ user, posts });
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

// 🔥 FOLLOW / UNFOLLOW (Updated for DB Notification + Auto-Delete)
app.put("/api/user/follow/:id", verifyToken, async (req, res) => {
    try {
        const targetId = req.params.id;
        if (targetId === req.user.id) return res.status(400).json({ error: "Cannot follow yourself" });

        const targetUser = await User.findById(targetId);
        const me = await User.findById(req.user.id);
        const isFollowing = targetUser.followers.includes(req.user.id);

        if (isFollowing) {
            // Unfollow
            await User.findByIdAndUpdate(targetId, { $pull: { followers: req.user.id } });
            await User.findByIdAndUpdate(req.user.id, { $pull: { following: targetId } });
            // Auto Delete Notification
            await Notification.findOneAndDelete({ recipient: targetId, sender: req.user.id, type: 'follow' });
            res.json({ status: "unfollowed" });
        } else {
            // Follow
            await User.findByIdAndUpdate(targetId, { $addToSet: { followers: req.user.id } });
            await User.findByIdAndUpdate(req.user.id, { $addToSet: { following: targetId } });

            await new Notification({ recipient: targetId, sender: req.user.id, type: 'follow', message: `started following you.` }).save();
            await sendPushNotification(targetId, `${decryptChat(me.name)} started following you.`, "follow", me, me._id);

            res.json({ status: "followed" });
        }
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

app.get("/api/user/followers/:id", verifyToken, async (req, res) => {
    try { const user = await User.findById(req.params.id).populate("followers", "name photo username").lean(); if(user && user.followers) { user.followers.forEach(f => { if(f.name) f.name = decryptChat(f.name); }); } res.json(user ? user.followers : []); } catch (e) { res.status(500).json({ error: "Error" }); }
});

app.get("/api/user/following/:id", verifyToken, async (req, res) => {
    try { const user = await User.findById(req.params.id).populate("following", "name photo username").lean(); if(user && user.following) { user.following.forEach(f => { if(f.name) f.name = decryptChat(f.name); }); } res.json(user ? user.following : []); } catch (e) { res.status(500).json({ error: "Error" }); }
});

app.put("/api/user/update", verifyToken, async (req, res) => {
    try {
        const { name, headline, country, language, experience } = req.body;
        const updateData = {};
        
        if (name) {
            if (name.length > 30) return res.status(400).json({ error: "Name cannot exceed 30 characters" });
            updateData.name = encryptChat(name);
        }
        
        if (headline) updateData.headline = encryptChat(headline);
        if (country) updateData.country = country;
        if (language) updateData.language = language;
        if (experience) updateData.experience = experience;

        await User.findByIdAndUpdate(req.user.id, updateData); 
        res.json({ message: "Updated" }); 
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

app.post("/api/user/upload-photo", verifyToken, getUploadMiddleware("photo"), async (req, res) => {
    try {
    if (!req.file) return res.status(400).json({ error: "No file" });
    const url = req.file.path;
    await User.findByIdAndUpdate(req.user.id, { photo: url });
    res.json({ photoUrl: url });

    } catch (err) {
        res.status(500).json({ error: "Server Error" });
    }
});

app.get("/api/search", verifyToken, async (req, res) => {
    try {
        let queryRaw = req.query.q || "";
        if (Array.isArray(queryRaw)) queryRaw = queryRaw[0];
        const query = String(queryRaw).toLowerCase();
        const allUsers = await User.find({}).select("name photo username");
        const matchedUsers = allUsers.filter(u => {
            const decName = decryptChat(u.name) || "";
            if (decName.toLowerCase().includes(query)) return true;
            if (u.username && u.username.toLowerCase().includes(query)) return true;
            return false;
        }).map(u => ({
            _id: u._id,
            name: decryptChat(u.name),
            photo: u.photo,
            username: u.username
        }));
        res.json(matchedUsers);
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

app.put('/api/user/block/:id', verifyToken, async (req, res) => {
    try {
        const targetId = req.params.id;
        const me = await User.findById(req.user.id);
        const isBlocked = me.blockedUsers.includes(targetId);

        if (isBlocked) {
            await User.findByIdAndUpdate(req.user.id, { $pull: { blockedUsers: targetId } });
            res.json({ status: 'unblocked' });
        } else {
            await User.findByIdAndUpdate(req.user.id, { $addToSet: { blockedUsers: targetId }, $pull: { following: targetId } });
            await User.findByIdAndUpdate(targetId, { $pull: { followers: req.user.id } });
            res.json({ status: 'blocked' });
        }
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/user/report/:id', verifyToken, async (req, res) => {
    try {
        let targetUserId = req.params.id;
        let targetUser = await User.findById(targetUserId);

        // If not a user, maybe it's a postId?
        if (!targetUser) {
            const post = await mongoose.model("Post").findById(req.params.id);
            if (post) {
                targetUserId = post.userId;
                targetUser = await User.findById(targetUserId);
                
                // Also add reporter to post's reportedBy array
                if (!post.reportedBy.some(id => id.toString() === req.user.id)) {
                    await mongoose.model("Post").findByIdAndUpdate(req.params.id, { $push: { reportedBy: req.user.id } });
                }
            }
        }

        if (!targetUser) return res.status(404).json({ error: "User or Post not found" });

        if (targetUser.reportedBy && targetUser.reportedBy.some(id => id.toString() === req.user.id)) {
            return res.status(400).json({ error: "You have already reported this account. If you don't want to see their videos, you can block it." });
        }

        await User.findByIdAndUpdate(targetUserId, { 
            $inc: { reportCount: 1 },
            $push: { reportedBy: req.user.id }
        });
        res.json({ message: "Reported" });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// --- YOUTUBE API HELPER ---
async function getYouTubeVideoDetails(videoUrl) {
    if (!videoUrl) return null;
    const match = videoUrl.match(/(?:youtube\.com\/(?:[^\/]+\/.+\/|(?:v|e(?:mbed)?)\/|.*[?&]v=)|youtu\.be\/)([^"&?\/\s]{11})/i);
    if (!match) return null;
    
    const videoId = match[1];
    const API_KEY = process.env.YOUTUBE_API_KEY; 
    if (!API_KEY) {
        // Fallback check using oembed if API key missing
        try {
            await axios.get(`https://www.youtube.com/oembed?url=https://www.youtube.com/watch?v=${videoId}&format=json`);
            return null;
        } catch (e) {
            if (e.response && (e.response.status === 401 || e.response.status === 404)) {
                return { error: 'not_embeddable' };
            }
            return null;
        }
    }
    
    try {
        const response = await axios.get(`https://www.googleapis.com/youtube/v3/videos?part=snippet,status&id=${videoId}&key=${API_KEY}`);
        if (!response.data.items || response.data.items.length === 0) return null;
        
        const item = response.data.items[0];
        // Ensure embedding is allowed by the video owner
        if (item.status && item.status.embeddable === false) {
            return { error: 'not_embeddable' };
        }

        const data = item.snippet;
        return {
            title: data.title,
            tags: data.tags || []
        };
    } catch (error) {
        console.error("YouTube API Error:", error.message);
        return null;
    }
}

// --- MY CLASSES (SAVED CLASSES) ---
app.get('/api/user/saved-classes', verifyToken, async (req, res) => {
    try {
        const user = await User.findById(req.user.id)
            .populate({
                path: 'savedClasses',
                populate: { path: 'userId', select: 'name photo username country headline' }
            })
            .lean();
        const classes = (user && Array.isArray(user.savedClasses))
            ? user.savedClasses.filter(Boolean).map(p => decryptPostDoc({ ...p }))
            : [];
        res.json({ success: true, data: classes });
    } catch (err) { res.status(500).json({ success: false, error: err.message }); }
});

app.post('/api/user/save-class', verifyToken, async (req, res) => {
    try {
        const { postIds } = req.body;
        if (!postIds || !Array.isArray(postIds)) return res.status(400).json({ success: false, message: "postIds array required" });
        await User.findByIdAndUpdate(req.user.id, { $addToSet: { savedClasses: { $each: postIds } } });
        res.json({ success: true, message: "Classes saved successfully" });
    } catch (err) { res.status(500).json({ success: false, error: err.message }); }
});

app.post('/api/user/remove-class', verifyToken, async (req, res) => {
    try {
        const { postId } = req.body;
        if (!postId) return res.status(400).json({ success: false, message: "postId required" });
        await User.findByIdAndUpdate(req.user.id, { $pull: { savedClasses: postId } });
        res.json({ success: true, message: "Class removed successfully" });
    } catch (err) { res.status(500).json({ success: false, error: err.message }); }
});

// --- PLAYLISTS ---
app.get('/api/user/playlists', verifyToken, async (req, res) => {
    try {
        const user = await User.findById(req.user.id)
            .populate({
                path: 'playlists.posts',
                populate: { path: 'userId', select: 'name photo username country headline' }
            })
            .lean();
        const playlists = (user && Array.isArray(user.playlists))
            ? user.playlists.map(pl => ({
                ...pl,
                posts: (pl.posts || []).filter(Boolean).map(p => decryptPostDoc({ ...p }))
            }))
            : [];
        res.json({ success: true, data: playlists });
    } catch (err) { res.status(500).json({ success: false, error: err.message }); }
});

app.post('/api/user/playlists/create', verifyToken, async (req, res) => {
    try {
        const { name, postId } = req.body;
        if (!name) return res.status(400).json({ success: false, message: "Playlist name is required" });
        
        const newPlaylist = { name, posts: postId ? [postId] : [] };
        const user = await User.findByIdAndUpdate(
            req.user.id,
            { $push: { playlists: newPlaylist } },
            { new: true }
        )
            .populate({
                path: 'playlists.posts',
                populate: { path: 'userId', select: 'name photo username country headline' }
            })
            .lean();
        const playlists = (user && Array.isArray(user.playlists))
            ? user.playlists.map(pl => ({
                ...pl,
                posts: (pl.posts || []).filter(Boolean).map(p => decryptPostDoc({ ...p }))
            }))
            : [];
        
        res.json({ success: true, message: "Playlist created successfully", data: playlists });
    } catch (err) { res.status(500).json({ success: false, error: err.message }); }
});

app.post('/api/user/playlists/toggle', verifyToken, async (req, res) => {
    try {
        const { playlistId, postId } = req.body;
        if (!playlistId || !postId) return res.status(400).json({ success: false, message: "playlistId and postId are required" });
        
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ success: false, message: "User not found" });
        
        const playlist = user.playlists.id(playlistId);
        if (!playlist) return res.status(404).json({ success: false, message: "Playlist not found" });
        
        const postIndex = playlist.posts.findIndex(p => p.toString() === postId.toString());
        let action = "";
        let isDeleted = false;
        
        if (postIndex > -1) {
            playlist.posts.splice(postIndex, 1);
            action = "removed";
            
            // Auto delete playlist if no videos remain
            if (playlist.posts.length === 0) {
                user.playlists.pull(playlistId);
                isDeleted = true;
                action = "removed_and_playlist_deleted";
            }
        } else {
            playlist.posts.push(postId);
            action = "added";
        }
        
        await user.save();
        res.json({ success: true, message: `Post ${action} successfully`, action, playlistDeleted: isDeleted });
    } catch (err) { res.status(500).json({ success: false, error: err.message }); }
});

app.post('/api/user/playlists/delete', verifyToken, async (req, res) => {
    try {
        const { playlistId } = req.body;
        if (!playlistId) return res.status(400).json({ success: false, message: "playlistId is required" });
        await User.findByIdAndUpdate(req.user.id, { $pull: { playlists: { _id: playlistId } } });
        res.json({ success: true, message: "Playlist deleted successfully" });
    } catch (err) { res.status(500).json({ success: false, error: err.message }); }
});

// --- 🔥 POST CREATION ---
app.post("/api/posts/create", verifyToken, getUploadArrayMiddleware("postImages", 10), async (req, res) => {
    console.log("📥 Create Post Request Recieved"); // DEBUG
    try {
        let fileUrl = "";
        let isVideo = false;
        let imagesArray = [];

        if (req.files && req.files.length > 0) {
            console.log("📁 Files Detected:", req.files.length);
            if (req.files[0].mimetype.startsWith('video')) {
                isVideo = true;
                fileUrl = req.files[0].path;
            } else {
                imagesArray = req.files.map(f => f.path);
                fileUrl = imagesArray[0]; // Fallback for old clients/frontend expecting single image
            }
        } else if (req.file) { // Fallback in case old single middleware was somehow used
            console.log("📁 File Detected:", req.file.path, "Type:", req.file.mimetype);
            if (req.file.mimetype.startsWith('video')) {
                isVideo = true;
                fileUrl = req.file.path;
            } else {
                fileUrl = req.file.path;
                imagesArray = [fileUrl];
            }
        } else {
            console.log("📝 Text-only post");
        }

        // Keyword Extraction Logic
        const keywordsList = ["love", "farming", "factory", "tech", "music", "dance", "comedy", "sports", "gaming", "news", "education", "motivation"];
        const contentLower = (req.body.content || "").toLowerCase();
        const extractedKeywords = keywordsList.filter(kw => contentLower.includes(kw));

        // YouTube Tag Extraction Logic
        let extractedVideoTags = [];
        let videoTitle = "";
        let submittedLink = req.body.link || "";

        if (!submittedLink && req.body.content) {
            const ytMatch = req.body.content.match(/(https?:\/\/(?:www\.)?(?:youtube\.com|youtu\.be)\/[^\s]+)/);
            if (ytMatch) submittedLink = ytMatch[1];
        }

        if (submittedLink && (submittedLink.includes('youtu.be') || submittedLink.includes('youtube.com'))) {
            const details = await getYouTubeVideoDetails(submittedLink);
            if (details) {
                if (details.error === 'not_embeddable') {
                    return res.status(400).json({ error: "This YouTube video has disabled embedding by its owner. It cannot be uploaded." });
                }
                extractedVideoTags = details.tags ? details.tags.map(t => typeof t === 'string' ? t.toLowerCase() : '') : []; 
                videoTitle = details.title || "";
            }
        }

        const newPost = new Post({
            userId: req.user.id,
            content: encryptChat(req.body.content),
            image: isVideo ? "" : fileUrl,
            images: isVideo ? [] : imagesArray,
            video: isVideo ? fileUrl : "",
            category: isVideo ? 'reel' : 'general',
            keywords: extractedKeywords,
            link: submittedLink,
            videoTitle: videoTitle,
            videoTags: extractedVideoTags
        });

        await newPost.save();
        console.log("✅ Post Saved to DB. ID:", newPost._id);

        const user = await User.findById(req.user.id);
        if (user && user.followers.length > 0) {
            console.log(`🔔 Sending Notifications to ${user.followers.length} followers`);

            // DB Notification For Followers
            const notifications = user.followers.map(fId => ({
                recipient: fId, sender: req.user.id, type: 'post',
                message: `added a new post.`, relatedId: newPost._id
            }));
            await Notification.insertMany(notifications);

            // Push Notification For Followers
            const followers = await User.find({ _id: { $in: user.followers }, fcmToken: { $exists: true } });
            const tokens = followers.map(u => u.fcmToken);
            if (tokens.length > 0) {
                console.log(`📤 Broadcasting FCM to ${tokens.length} devices`);
                await admin.messaging().sendEachForMulticast({
                    tokens,
                    notification: { title: "New Post", body: `${user.name} posted something new!` }
                });
            }
        }
        res.status(201).json(newPost);
    } catch (e) {
        console.error("❌ Post Create Error:", e);
        res.status(500).json({ error: "Upload Failed: " + e.message });
    }
});

// --- 🎥 YOUTUBE VIDEO FEED ---
app.get("/api/videos/feed", verifyToken, async (req, res) => {
    try {
        const currentUser = await User.findById(req.user.id);
        const prefCategories = currentUser.preferredCategories || [];

        let videoPosts = await Post.find({ 
            link: { $regex: 'youtu', $options: 'i' },
            userId: { $nin: currentUser.blockedUsers } 
        })
        .populate("userId", "name photo username country")
        .sort({ createdAt: -1 })
        .lean();

        // Sort by matching preferredCategories (if any)
        if (prefCategories.length > 0) {
            videoPosts.sort((a, b) => {
                const aMatch = (a.videoTags || []).some(tag => prefCategories.includes((tag || '').toLowerCase())) ? 1 : 0;
                const bMatch = (b.videoTags || []).some(tag => prefCategories.includes((tag || '').toLowerCase())) ? 1 : 0;
                return bMatch - aMatch;
            });
        }

        // Decrypt
        videoPosts.forEach(p => {
            if (p.content) p.content = decryptChat(p.content);
            if (p.userId && p.userId.name) p.userId.name = decryptChat(p.userId.name);
            if (p.userId && p.userId.country) p.userId.country = decryptChat(p.userId.country);
        });

        res.json(videoPosts);
    } catch (e) {
        res.status(500).json({ error: "Error fetching video feed" });
    }
});

// --- 🎯 UPDATE USER PREFERENCES ---
app.post("/api/user/preferences", verifyToken, async (req, res) => {
    try {
        const { categories } = req.body;
        if (Array.isArray(categories)) {
            const formatted = categories.map(c => typeof c === 'string' ? c.toLowerCase() : '');
            await User.findByIdAndUpdate(req.user.id, { 
                $addToSet: { preferredCategories: { $each: formatted } } 
            });
        }
        res.json({ message: "Preferences updated" });
    } catch (e) { res.status(500).json({ error: "Error updating preferences" }); }
});



function decryptPostDoc(p) {
    if (!p) return p;
    if (p.content) p.content = decryptChat(p.content);
    if (p.userId && typeof p.userId === 'object') {
        if (p.userId.name) p.userId.name = decryptChat(p.userId.name);
        if (p.userId.country) p.userId.country = decryptChat(p.userId.country);
    }
    if (p.comments) {
        p.comments.forEach(c => {
            if (c.text) c.text = decryptChat(c.text);
            if (c.userId && c.userId.name) c.userId.name = decryptChat(c.userId.name);
            if (c.userName) c.userName = decryptChat(c.userName);
        });
    }
    return p;
}

// Instagram-style Delta Sync: returns ONLY new posts since `since`,
// active post IDs (to purge deleted posts WITHOUT storing deleted data anywhere),
// and lightweight like/comment counters for in-place UI updates.
app.get("/api/posts/sync", verifyToken, async (req, res) => {
    try {
        const currentUser = await User.findById(req.user.id).select("blockedUsers").lean();
        const blockedUsers = (currentUser && currentUser.blockedUsers) ? currentUser.blockedUsers : [];
        const baseFilter = { userId: { $nin: blockedUsers } };

        const sinceRaw = req.query.since;
        const sinceDate = sinceRaw ? new Date(sinceRaw) : null;
        const hasValidSince = sinceDate && !isNaN(sinceDate.getTime());

        const [metaDocs, newPosts] = await Promise.all([
            Post.find(baseFilter)
                .select("_id likes comments")
                .sort({ createdAt: -1 })
                .lean(),
            hasValidSince
                ? Post.find({ ...baseFilter, createdAt: { $gt: sinceDate } })
                    .populate("userId", "name photo username country headline")
                    .populate("comments.userId", "name photo username")
                    .sort({ createdAt: -1 })
                    .lean()
                : Promise.resolve([])
        ]);

        const myIdStr = req.user.id.toString();
        const activeIds = [];
        const counts = {};
        for (let i = 0; i < metaDocs.length; i++) {
            const d = metaDocs[i];
            const idStr = d._id.toString();
            activeIds.push(idStr);
            const likesArr = Array.isArray(d.likes) ? d.likes : [];
            const liked = likesArr.some(l => l && l.toString() === myIdStr) ? 1 : 0;
            counts[idStr] = [likesArr.length, Array.isArray(d.comments) ? d.comments.length : 0, liked];
        }

        newPosts.forEach(decryptPostDoc);
        res.json({
            serverTime: new Date().toISOString(),
            activeIds,
            counts,
            newPosts
        });
    } catch (e) {
        console.error("❌ Posts Sync Error:", e);
        res.status(500).json({ error: "Sync error" });
    }
});

app.get("/api/posts/:id", verifyToken, async (req, res) => {
    try {
        if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
            return res.status(400).json({ error: "Invalid post id" });
        }
        const post = await Post.findById(req.params.id)
            .populate("userId", "name photo username country headline")
            .populate("comments.userId", "name photo username")
            .lean();
        if (!post) return res.status(404).json({ error: "Post not found" });
        res.json(decryptPostDoc(post));
    } catch (e) {
        res.status(500).json({ error: "Error" });
    }
});

app.get("/api/posts", verifyToken, async (req, res) => {
    try {
        const currentUser = await User.findById(req.user.id).select("blockedUsers").lean();
        const blockedUsers = (currentUser && currentUser.blockedUsers) ? currentUser.blockedUsers : [];
        const prefKeyword = req.query.preferredKeyword;
        const type = req.query.type; // optional: 'feed' | 'reels'
        const limitNum = req.query.limit ? Math.min(Math.max(parseInt(req.query.limit, 10) || 40, 1), 200) : 0;
        const skipNum = req.query.skip ? Math.max(parseInt(req.query.skip, 10) || 0, 0) : 0;

        const baseFilter = { userId: { $nin: blockedUsers } };
        if (type === 'feed') {
            baseFilter.category = { $nin: ['reel', 'youtube_reel'] };
        } else if (type === 'reels') {
            baseFilter.$or = [
                { category: { $in: ['reel', 'youtube_reel'] } },
                { video: { $exists: true, $ne: "" } }
            ];
        }

        let posts = [];

        if (prefKeyword) {
            let prefQuery = Post.find({ ...baseFilter, keywords: prefKeyword })
                .populate("userId", "name photo username country headline")
                .populate("comments.userId", "name photo username")
                .sort({ createdAt: -1 })
                .lean();
            let otherQuery = Post.find({ ...baseFilter, keywords: { $ne: prefKeyword } })
                .populate("userId", "name photo username country headline")
                .populate("comments.userId", "name photo username")
                .sort({ createdAt: -1 })
                .lean();

            if (limitNum > 0) {
                prefQuery = prefQuery.skip(skipNum).limit(limitNum);
                otherQuery = otherQuery.skip(skipNum).limit(limitNum);
            }

            const [prefPosts, otherPosts] = await Promise.all([prefQuery, otherQuery]);

            let prefIndex = 0;
            let otherIndex = 0;

            while (prefIndex < prefPosts.length || otherIndex < otherPosts.length) {
                let burst = Math.floor(Math.random() * 5) + 4;
                for (let i = 0; i < burst && prefIndex < prefPosts.length; i++) {
                    posts.push(prefPosts[prefIndex++]);
                }
                if (otherIndex < otherPosts.length) {
                    posts.push(otherPosts[otherIndex++]);
                }
            }
            if (limitNum > 0 && posts.length > limitNum) {
                posts = posts.slice(0, limitNum);
            }
        } else {
            let query = Post.find(baseFilter)
                .populate("userId", "name photo username country headline")
                .populate("comments.userId", "name photo username")
                .sort({ createdAt: -1 })
                .lean();
            if (limitNum > 0) {
                query = query.skip(skipNum).limit(limitNum);
            }
            posts = await query;
        }

        posts.forEach(decryptPostDoc);
        res.json(posts);
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

app.delete("/api/posts/:id", verifyToken, async (req, res) => {
    try {
        const postId = req.params.id;
        if (!mongoose.Types.ObjectId.isValid(postId)) {
            return res.status(400).json({ error: "Invalid post id" });
        }
        const post = await Post.findOne({ _id: postId, userId: req.user.id });
        if (!post) {
            return res.status(404).json({ error: "Post not found or unauthorized" });
        }

        // Evict decrypted strings from server memory cache
        evictFromDecryptCache(post.content);
        if (Array.isArray(post.comments)) {
            post.comments.forEach(c => evictFromDecryptCache(c.text, c.userName));
        }

        await Post.findByIdAndDelete(post._id);

        // Cascade-remove all references to this post everywhere on server
        const postObjId = post._id;
        await Promise.all([
            Notification.deleteMany({ relatedId: postId }),
            User.updateMany(
                { $or: [{ savedClasses: postObjId }, { "playlists.posts": postObjId }] },
                { $pull: { savedClasses: postObjId, "playlists.$[].posts": postObjId } }
            )
        ]);
        // Auto-delete any playlists that became empty
        await User.updateMany(
            { "playlists.posts": { $size: 0 } },
            { $pull: { playlists: { posts: { $size: 0 } } } }
        );

        if (req.io) {
            const mediaUrls = [post.image, post.video, ...(Array.isArray(post.images) ? post.images : [])].filter(Boolean);
            req.io.emit("postDeleted", { postId, mediaUrls });
        }

        res.json({ message: "Deleted", postId });
    } catch (e) {
        console.error("❌ Post Delete Error:", e);
        res.status(500).json({ error: "Failed to delete post" });
    }
});

// 🔥 LIKE / UNLIKE (Updated for DB Notification + Auto-Delete)
app.put("/api/posts/like/:id", verifyToken, async (req, res) => {
    try {
        const post = await Post.findById(req.params.id);
        const user = await User.findById(req.user.id);

        if (post.likes.includes(req.user.id)) {
            // Unlike
            post.likes.pull(req.user.id);
            await Notification.findOneAndDelete({ recipient: post.userId, sender: req.user.id, type: 'like', relatedId: post._id });
        } else {
            // Like
            post.likes.push(req.user.id);
            if (post.userId.toString() !== req.user.id) {
                await sendPushNotification(post.userId, `${decryptChat(user.name)} liked your post.`, 'like', user, post._id, post.image);
                await new Notification({ recipient: post.userId, sender: req.user.id, type: 'like', message: `liked your post.`, relatedId: post._id }).save();
            }
        }
        await post.save();
        res.json(post.likes);
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

// 🔥 COMMENT (Updated for DB Notification)
app.post("/api/posts/comment/:id", verifyToken, async (req, res) => {
    try {
        const user = await User.findById(req.user.id);
        const post = await Post.findById(req.params.id);
        const encText = encryptChat(req.body.text);
        post.comments.push({ userId: user._id, userName: user.name, text: encText });
        await post.save();

        if (post.userId.toString() !== req.user.id) {
            await sendPushNotification(post.userId, `${decryptChat(user.name)} commented: ${req.body.text}`, 'comment', user, post._id, post.image);
            await new Notification({ recipient: post.userId, sender: req.user.id, type: 'comment', message: `commented on your post.`, relatedId: post._id }).save();
        }

        const decComments = post.comments.map(c => {
            const obj = c.toObject();
            obj.text = decryptChat(obj.text);
            obj.userName = decryptChat(obj.userName);
            return obj;
        });

        res.json(decComments);
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

// 🔥 DELETE COMMENT (Updated for Auto-Delete Notification)
app.delete("/api/posts/comment/:postId/:commentId", verifyToken, async (req, res) => {
    try {
        const post = await Post.findById(req.params.postId);
        if (!post) return res.status(404).json({ error: "Post not found" });
        const comment = post.comments.id(req.params.commentId);
        if (!comment) return res.status(404).json({ error: "Comment not found" });

        if (post.userId.toString() !== req.user.id && comment.userId.toString() !== req.user.id) {
            return res.status(403).json({ error: "Unauthorized to delete this comment" });
        }

        const commentOwnerId = comment.userId;
        evictFromDecryptCache(comment.text, comment.userName);
        comment.deleteOne();
        await post.save();

        if (post.userId.toString() !== commentOwnerId.toString()) {
            await Notification.findOneAndDelete({ recipient: post.userId, sender: commentOwnerId, type: 'comment', relatedId: post._id.toString() });
        }

        if (req.io) {
            req.io.emit("commentDeleted", { postId: req.params.postId, commentId: req.params.commentId });
        }

        const decComments = post.comments.map(c => {
            const obj = c.toObject();
            obj.text = decryptChat(obj.text);
            obj.userName = decryptChat(obj.userName);
            return obj;
        });

        res.json(decComments);
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

// 🔥 UPDATED NOTIFICATION ROUTE (No-Cache Fix)
app.get("/api/notifications", verifyToken, async (req, res) => {
    try {
        // Browser ko purana data save karne se rokne ke liye strict rules
        res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
        res.set('Expires', '-1');
        res.set('Pragma', 'no-cache');

        const notifs = await Notification.find({ recipient: req.user.id })
            .populate("sender", "name photo")
            .sort({ createdAt: -1 })
            .limit(100)
            .lean();
            
        if (notifs) {
            notifs.forEach(n => {
                if (n.sender && n.sender.name) n.sender.name = decryptChat(n.sender.name);
            });
        }
            
        res.json(notifs);
    } catch (e) {
        res.status(500).json({ error: "Error fetching notifications" });
    }
});

app.delete('/api/notifications/:id', verifyToken, async (req, res) => {
    try {
        const deleted = await Notification.findOneAndDelete({ _id: req.params.id, recipient: req.user.id });
        if (!deleted) return res.status(404).json({ error: "Notification not found" });
        if (req.io && req.userSockets && req.userSockets.has(req.user.id)) {
            req.io.to(req.userSockets.get(req.user.id)).emit("notificationDeleted", { id: req.params.id });
        }
        res.json({ msg: "Deleted", id: req.params.id });
    } catch (e) {
        res.status(500).json({ error: "Failed to delete notification" });
    }
});

// --- CHAT WITH ENCRYPTION & DECRYPTION ---
app.get("/api/chat/conversations", verifyToken, async (req, res) => {
    try {
        const messages = await Message.find({ $or: [{ senderId: req.user.id }, { receiverId: req.user.id }] })
            .select("senderId receiverId timestamp")
            .populate("senderId", "name photo")
            .populate("receiverId", "name photo")
            .sort({ timestamp: -1 })
            .limit(500)
            .lean();
        const usersMap = new Map();
        messages.forEach(msg => {
            if (!msg.senderId || !msg.receiverId) return;
            const other = msg.senderId._id.toString() === req.user.id ? msg.receiverId : msg.senderId;
            if (other && !usersMap.has(other._id.toString())) {
                usersMap.set(other._id.toString(), {
                    _id: other._id,
                    name: decryptChat(other.name),
                    photo: other.photo
                });
            }
        });
        
        // 🔥 CACHE FIX: Android ko list save karne se rokne ke liye
        res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
        res.set('Expires', '-1');
        res.set('Pragma', 'no-cache');
        
        res.json(Array.from(usersMap.values()));
    } catch (e) {
        res.status(500).json({ error: "Error fetching conversations" });
    }
});

app.get("/api/messages/:otherId", verifyToken, async (req, res) => {
    try {
        const limitNum = req.query.limit ? Math.min(Math.max(parseInt(req.query.limit, 10) || 100, 1), 500) : 200;
        const msgs = await Message.find({
            $or: [
                { senderId: req.user.id, receiverId: req.params.otherId },
                { senderId: req.params.otherId, receiverId: req.user.id }
            ]
        })
            .sort({ timestamp: -1 })
            .limit(limitNum)
            .lean();
        msgs.reverse();

        const decryptedMsgs = msgs.map(msg => {
            let cleanContent = msg.content;
            let cleanFileUrl = msg.fileUrl;
            
            // Text message decryption
            if (msg.type === 'text') {
                cleanContent = decryptChat(msg.content);
            }
            
            // 🔥 PRODUCTION PATCH: Media Link Auto-Decryption for Frontend Compatibility
            if ((msg.type === 'image' || msg.type === 'video') && msg.fileUrl) {
                cleanFileUrl = decryptChat(msg.fileUrl);
            }
            
            return {
                _id: msg._id, senderId: msg.senderId, receiverId: msg.receiverId,
                content: cleanContent, type: msg.type, fileUrl: cleanFileUrl, createdAt: msg.createdAt, reaction: msg.reaction || ""
            };
        });

        // 🔥 CACHE FIX: Android ko order, purani chat save na kare
        res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
        res.set('Expires', '-1');
        res.set('Pragma', 'no-cache');
        res.json(decryptedMsgs);
    } catch (e) {
        res.status(500).json({ error: "Error fetching messages" });
    }
});

// 🔥 TEXT MESSAGE (Updated for DB Notification Throttling)
app.post("/api/messages", verifyToken, async (req, res) => {
    try {
    const { receiverId, content } = req.body;
    const securedContent = encryptChat(content);

    const newMessage = await new Message({ senderId: req.user.id, receiverId, content: securedContent }).save();

    const emittedMessage = {
        _id: newMessage._id, senderId: newMessage.senderId, receiverId: newMessage.receiverId,
        content: content, type: newMessage.type, fileUrl: newMessage.fileUrl, createdAt: newMessage.createdAt, reaction: newMessage.reaction || ""
    };
    if (req.userSockets && req.userSockets.has(receiverId)) {
        req.io.to(req.userSockets.get(receiverId)).emit("receiveMessage", emittedMessage);
    }

    const user = await User.findById(req.user.id);
    await sendPushNotification(receiverId, content, 'message', user, user._id);
    
    // Throttling: Only save local notification if there isn't one from this sender in the last 10 mins
    const tenMinsAgo = new Date(Date.now() - 10 * 60 * 1000);
    const recentNotif = await Notification.findOne({ recipient: receiverId, sender: req.user.id, type: 'message', createdAt: { $gte: tenMinsAgo } });
    if (!recentNotif) {
        await new Notification({ recipient: receiverId, sender: req.user.id, type: 'message', message: `sent you a message.` }).save();
    }

    // 🔥 CACHE FIX
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.set('Expires', '-1');
    res.set('Pragma', 'no-cache');
    res.json({ message: "Sent", data: emittedMessage });

    } catch (err) {
        res.status(500).json({ error: "Server Error" });
    }
});

// 🔥 MESSAGE REACTION (Emoji)
app.put("/api/messages/react/:id", verifyToken, async (req, res) => {
    try {
        const messageId = req.params.id;
        const { emoji } = req.body; 
        
        const message = await Message.findById(messageId);
        if (!message) {
            return res.status(404).json({ success: false, error: "Message not found" });
        }
        if (![String(message.senderId), String(message.receiverId)].includes(req.user.id)) {
            return res.status(403).json({ success: false, error: "Unauthorized" });
        }
        if (emoji !== null && (typeof emoji !== 'string' || emoji.length > 8 || /[<>"'&]/.test(emoji))) {
            return res.status(400).json({ success: false, error: "Invalid reaction" });
        }
        
        if (emoji === null || message.reaction === emoji) {
            message.reaction = ""; 
        } else {
            message.reaction = emoji; 
        }
        await message.save();
        res.json({ success: true, reaction: message.reaction });
    } catch (error) {
        res.status(500).json({ success: false, error: error.message });
    }
});

// 🔥 FILE/IMAGE/VIDEO MESSAGE (Upgraded with Encrypted DB Link Protection)
app.post("/api/messages/upload", verifyToken, getUploadMiddleware("chatFile"), async (req, res) => {
    try {
    if (!req.file) return res.status(400).json({ error: "No file uploaded" });
    
    const type = req.file.mimetype.startsWith("video") ? "video" : "image";
    
    // 🔥 PRODUCTION PATCH: Cloudinary raw path secured via AES-Obfuscation before hitting MongoDB
    const securedFileUrl = encryptChat(req.file.path);
    
    const newMessage = await new Message({ senderId: req.user.id, receiverId: req.body.receiverId, content: "", type, fileUrl: securedFileUrl }).save();

    const emittedMessage = {
        _id: newMessage._id, senderId: newMessage.senderId, receiverId: newMessage.receiverId,
        content: "", type: newMessage.type, fileUrl: req.file.path, createdAt: newMessage.createdAt, reaction: newMessage.reaction || ""
    };
    if (req.userSockets && req.userSockets.has(req.body.receiverId)) {
        req.io.to(req.userSockets.get(req.body.receiverId)).emit("receiveMessage", emittedMessage);
    }
    // Notification logic intact
    const user = await User.findById(req.user.id);
    await sendPushNotification(req.body.receiverId, `${decryptChat(user.name)} sent an attachment.`, 'message', user, user._id);
    
    // Throttling: Only save local notification if there isn't one from this sender in the last 10 mins
    const tenMinsAgo = new Date(Date.now() - 10 * 60 * 1000);
    const recentNotif = await Notification.findOne({ recipient: req.body.receiverId, sender: req.user.id, type: 'message', createdAt: { $gte: tenMinsAgo } });
    if (!recentNotif) {
        await new Notification({ recipient: req.body.receiverId, sender: req.user.id, type: 'message', message: `sent you an attachment.` }).save();
    }
    
    // 🔥 CACHE FIX
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.set('Expires', '-1');
    res.set('Pragma', 'no-cache');
    res.json({ message: "File Sent", data: emittedMessage });

    } catch (err) {
        res.status(500).json({ error: "Server Error" });
    }
});

app.delete("/api/messages/:id", verifyToken, async (req, res) => {
    try {
        const msg = await Message.findById(req.params.id);
        if (!msg) return res.status(404).json({ error: "Message not found" });
        const senderId = msg.senderId.toString();
        const receiverId = msg.receiverId.toString();
        if (senderId !== req.user.id && receiverId !== req.user.id) {
            return res.status(403).json({ error: "Unauthorized" });
        }
        evictFromDecryptCache(msg.content, msg.fileUrl);
        await Message.findByIdAndDelete(msg._id);

        if (req.io && req.userSockets) {
            const payload = { id: req.params.id, senderId, receiverId };
            if (req.userSockets.has(senderId)) req.io.to(req.userSockets.get(senderId)).emit("messageDeleted", payload);
            if (req.userSockets.has(receiverId)) req.io.to(req.userSockets.get(receiverId)).emit("messageDeleted", payload);
        }

        res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
        res.set('Expires', '-1');
        res.set('Pragma', 'no-cache');
        res.json({ message: "Deleted", id: req.params.id });
    } catch (e) {
        res.status(500).json({ error: "Failed to delete message" });
    }
});

app.delete("/api/messages/clear/:otherId", verifyToken, async (req, res) => {
    try {
        const otherId = req.params.otherId;
        const filter = {
            $or: [
                { senderId: req.user.id, receiverId: otherId },
                { senderId: otherId, receiverId: req.user.id }
            ]
        };
        const msgs = await Message.find(filter).select("content fileUrl").lean();
        msgs.forEach(m => evictFromDecryptCache(m.content, m.fileUrl));
        await Promise.all([
            Message.deleteMany(filter),
            Notification.deleteMany({
                type: 'message',
                $or: [
                    { recipient: req.user.id, sender: otherId },
                    { recipient: otherId, sender: req.user.id }
                ]
            })
        ]);

        if (req.io && req.userSockets) {
            const payload = { userA: req.user.id, userB: otherId };
            if (req.userSockets.has(req.user.id)) req.io.to(req.userSockets.get(req.user.id)).emit("chatCleared", payload);
            if (req.userSockets.has(otherId)) req.io.to(req.userSockets.get(otherId)).emit("chatCleared", payload);
        }

        res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
        res.set('Expires', '-1');
        res.set('Pragma', 'no-cache');
        res.json({ message: "Cleared" });
    } catch (e) {
        res.status(500).json({ error: "Failed to clear chat" });
    }
});
// --- JOBS & CLEANUP ---
app.get("/api/jobs/mantiks", async (req, res) => { try { const r = await axios.get('https://jsearch.p.rapidapi.com/search', { params: { query: `${req.query.what} in India` }, headers: { 'X-RapidAPI-Key': process.env.RAPID_API_KEY, 'X-RapidAPI-Host': 'jsearch.p.rapidapi.com' } }); res.json({ source: "JSearch", data: r.data.data }); } catch (err) { res.json({ data: [] }); } });
app.get("/api/jobs/google", async (req, res) => { try { const r = await axios.get(`https://serpapi.com/search.json?engine=google_jobs&q=${req.query.q}&location=${req.query.location}&api_key=${process.env.SERP_API_KEY}`); res.json({ source: "Google", data: r.data.jobs_results }); } catch (err) { res.status(500).json({ error: "Error" }); } });

// Lock all /api/admin/* routes behind x-admin-key header matching process.env.ADMIN_KEY
app.use('/api/admin', (req, res, next) => {
    if (process.env.ADMIN_KEY && req.get('x-admin-key') === process.env.ADMIN_KEY) {
        return next();
    }
    return res.status(403).json({ error: "Forbidden" });
});

app.get("/api/admin/cleanup-database", async (req, res) => {
    const allUsers = await User.find({}, "_id");
    const validIds = allUsers.map(u => u._id);
    await Post.deleteMany({ userId: { $nin: validIds } });
    res.json({ message: "Cleanup Done" });
});

// Removed open unauthenticated /api/user/fcm-token-update-manual route (security risk).


// ===================================================================
// 🎬 ADD YOUTUBE REELS TO "zobbly.com" ACCOUNT (100% SAFE IFRAME METHOD)
// ===================================================================
app.post("/api/admin/add-youtube-reel", async (req, res) => {
    try {
        const { youtubeUrl, title, username, category } = req.body;

        if (!youtubeUrl) {
            return res.status(400).json({ error: "YouTube URL is required!" });
        }

        const targetUsername = username || "zobbly.com";
        const postCategory = category || "youtube_reel";

        const zobblyUser = await User.findOne({ 
            $or: [{ username: targetUsername }, { email: targetUsername }, { name: targetUsername }] 
        });

        if (!zobblyUser) {
            return res.status(404).json({ error: `User '${targetUsername}' nahi mila!` });
        }

        // YouTube Link se ID nikalna
        let videoId = "";
        const url = youtubeUrl.trim();
        if (url.includes("shorts/")) {
            videoId = url.split("shorts/")[1].split("?")[0].split("&")[0];
        } else if (url.includes("live/")) {
            videoId = url.split("live/")[1].split("?")[0].split("&")[0];
        } else if (url.includes("v=")) {
            videoId = url.split("v=")[1].split("&")[0];
        } else if (url.includes("youtu.be/")) {
            videoId = url.split("youtu.be/")[1].split("?")[0].split("&")[0];
        } else if (url.includes("embed/")) {
            videoId = url.split("embed/")[1].split("?")[0].split("&")[0];
        } else {
            videoId = url;
        }

        // ✅ SAFE TAREQA: YouTube Embed URL taiyar karna
        const embedUrl = `https://www.youtube.com/embed/${videoId}?autoplay=1&loop=1&controls=0&modestbranding=1&rel=0&showinfo=0&disablekb=1&playsinline=1`;

        // Keyword Extraction Logic
        const keywordsList = ["love", "farming", "factory", "tech", "music", "dance", "comedy", "sports", "gaming", "news", "education", "motivation"];
        const contentLower = (title || "Must Watch Zobbly Reel! 🔥").toLowerCase();
        const extractedKeywords = keywordsList.filter(kw => contentLower.includes(kw));

        const defaultTitle = postCategory === "news" ? "Latest Zobbly News! 📰" : "Must Watch Zobbly Reel! 🔥";
        const newPost = new Post({
            userId: zobblyUser._id,
            content: title || defaultTitle,
            image: "", 
            video: embedUrl, 
            category: postCategory,
            keywords: extractedKeywords
        });

        await newPost.save();
        console.log(`✅ YouTube Reel successfully added!`);
        res.status(201).json({ message: "Reel added successfully!", post: newPost });

    } catch (error) {
        console.error("❌ Add YouTube Reel Error:", error);
        res.status(500).json({ error: "Server Error" });
    }
});

// 🎬 ADD YOUTUBE POST TO "zobbly.com" ACCOUNT (FEED FORMAT)
// ===================================================================
app.post("/api/admin/add-youtube-post", async (req, res) => {
    try {
        const { youtubeUrl, title, username, category } = req.body;

        if (!youtubeUrl) {
            return res.status(400).json({ error: "YouTube URL is required!" });
        }

        const targetUsername = username || "zobbly.com";
        const postCategory = category || "general";

        const zobblyUser = await User.findOne({ 
            $or: [{ username: targetUsername }, { email: targetUsername }, { name: targetUsername }] 
        });

        if (!zobblyUser) {
            return res.status(404).json({ error: `User '${targetUsername}' nahi mila!` });
        }

        // Keyword Extraction Logic
        const keywordsList = ["love", "farming", "factory", "tech", "music", "dance", "comedy", "sports", "gaming", "news", "education", "motivation"];
        const contentLower = (title || "Must Watch! 🔥").toLowerCase();
        const extractedKeywords = keywordsList.filter(kw => contentLower.includes(kw));
        
        let videoTitle = title || "Must Watch! 🔥";
        let extractedVideoTags = [];
        const details = await getYouTubeVideoDetails(youtubeUrl);
        if (details) {
            if (details.error === 'not_embeddable') {
                return res.status(400).json({ error: "This YouTube video has disabled embedding by its owner. It cannot be uploaded." });
            }
            extractedVideoTags = details.tags ? details.tags.map(t => typeof t === 'string' ? t.toLowerCase() : '') : []; 
            if(!title) videoTitle = details.title || videoTitle;
        }

        let finalCategory = postCategory;
        let finalLink = youtubeUrl;
        let finalVideo = "";

        // Auto-detect vertical YouTube Shorts (HEAD /shorts/<id> returns 200; 16:9 returns 303)
        const ytIdMatch = youtubeUrl.match(/(?:youtube\.com\/(?:[^\/]+\/.+\/|(?:v|e(?:mbed)?|shorts|live)\/|.*[?&]v=)|youtu\.be\/)([^"&?\/\s]{11})/i);
        if (ytIdMatch && ytIdMatch[1]) {
            const vidId = ytIdMatch[1];
            let isShort = youtubeUrl.toLowerCase().includes("/shorts/") || /#shorts?\b/i.test(videoTitle || "");
            if (!isShort) {
                try {
                    const checkRes = await axios.head(`https://www.youtube.com/shorts/${vidId}`, {
                        maxRedirects: 0,
                        validateStatus: () => true,
                        timeout: 5000,
                        headers: { "User-Agent": "Mozilla/5.0" }
                    });
                    if (checkRes.status === 200) isShort = true;
                } catch (_) {}
            }
            if (isShort) {
                finalCategory = "youtube_reel";
                finalVideo = `https://www.youtube.com/embed/${vidId}?autoplay=1&loop=1&controls=0&modestbranding=1&rel=0&showinfo=0&disablekb=1&playsinline=1`;
                finalLink = "";
            }
        }

        const newPost = new Post({
            userId: zobblyUser._id,
            content: encryptChat(videoTitle), // 🔒 Must be encrypted for normal feed
            image: "",
            video: finalVideo,
            category: finalCategory,
            keywords: extractedKeywords,
            link: finalLink,
            videoTitle: videoTitle,
            videoTags: extractedVideoTags
        });

        await newPost.save();
        console.log(`✅ YouTube Post successfully added to Feed!`);
        res.status(201).json({ message: "Post added successfully!", post: newPost });

    } catch (error) {
        console.error("❌ Add YouTube Post Error:", error);
        res.status(500).json({ error: "Server Error" });
    }
});


server.listen(PORT, () => console.log(`🚀 Zobbly Server Running on Port ${PORT}`));
