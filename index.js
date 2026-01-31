// --- FIREBASE ADMIN SETUP (Required for Push Notifications) ---
const admin = require("firebase-admin");

// ⚠️ IMPORTANT: Is file ko apne folder me rakhein
try {
    const serviceAccount = require("./zobbly-firebase-adminsdk.json");
    admin.initializeApp({
        credential: admin.credential.cert(serviceAccount)
    });
    console.log("✅ Firebase Admin Initialized");
} catch (error) {
    console.log("⚠️ Firebase Key missing! Notification nahi jayega.");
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

// --- CLOUDINARY SETUP ---
const cloudinary = require('cloudinary').v2;
const { CloudinaryStorage } = require('multer-storage-cloudinary');

const app = express();
const PORT = process.env.PORT || 5000;

// Base Route
app.get('/', (req, res) => {
  res.send("Hello! Server is Running (Zobbly Ultimate v4 with Reels Support)");
});

// ------------------- CLOUDINARY CONFIGURATION -------------------
cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

// Cloudinary Storage Engine
const storage = new CloudinaryStorage({
  cloudinary: cloudinary,
  params: {
    folder: 'zobbly_uploads',
    allowed_formats: ['jpg', 'png', 'jpeg', 'mp4', 'mov', 'webm', 'pdf'], // Video formats added
    resource_type: 'auto' // Important for auto-detecting video/image
  },
});

// Multer limit: 50MB tak allow karega
const upload = multer({ 
    storage,
    limits: { fileSize: 50 * 1024 * 1024 } 
});

// ------------------- MIDDLEWARE -------------------
// Express limits badhayi gayi hain videos ke liye
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));
app.use(cors({
    origin: "*",
    methods: ["GET", "POST", "PUT", "DELETE"],
    allowedHeaders: ["Content-Type", "x-auth-token"]
}));

// ------------------- DATABASE CONNECT -------------------
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log("✅ MongoDB Connected Successfully"))
  .catch((err) => console.log("❌ MongoDB Connection Error:", err));

// --- URL HELPER ---
const formatUrl = (url) => {
    if (!url || url === "") return "";
    if (url.startsWith("http")) return url; 
    return `https://zobbly.onrender.com${url.startsWith('/') ? '' : '/'}${url}`; 
};

// ======================= MIDDLEWARE =======================
const verifyToken = (req, res, next) => {
  const token = req.header("x-auth-token");
  if (!token) return res.status(401).json({ error: "Access Denied" });
  try {
    const verified = jwt.verify(token, process.env.JWT_SECRET);
    req.user = verified;
    // Update Last Active (Background)
    User.findByIdAndUpdate(verified.id, { lastActive: new Date() }).exec();
    next();
  } catch (err) { res.status(400).json({ error: "Invalid Token" }); }
};

// ======================= SCHEMAS =======================

// 1. User Schema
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
  experience: [{ company: String, role: String, year: String }],
  reportCount: { type: Number, default: 0 }, 
  blockedUsers: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }], 
  followers: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
  following: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
  lastActive: { type: Date, default: Date.now }
}, { timestamps: true });

const User = mongoose.model("User", userSchema);

// 2. OTP Schema
const otpSchema = new mongoose.Schema({
    email: { type: String, required: true },
    otp: { type: String, required: true },
    createdAt: { type: Date, default: Date.now, expires: 600 } 
});
const Otp = mongoose.model("Otp", otpSchema);

// 3. Notification Schema
const notificationSchema = new mongoose.Schema({
    recipient: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    sender: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true }, 
    type: { type: String, required: true }, 
    message: { type: String },
    relatedId: { type: String }, 
    isRead: { type: Boolean, default: false }
}, { timestamps: true });

const Notification = mongoose.model("Notification", notificationSchema);

// 4. Post Schema (Updated for Video)
const postSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    content: { type: String, required: true },
    image: { type: String }, 
    video: { type: String }, // ✅ Added Video Field
    likes: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }], 
    comments: [{ 
        userId: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
        userName: String,
        text: String,
        createdAt: { type: Date, default: Date.now }
    }],
    reportedBy: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
    views: { type: Number, default: 0 },
    category: { type: String, default: 'general' }
}, { timestamps: true });

const Post = mongoose.model("Post", postSchema);

// 5. Message Schema
const messageSchema = new mongoose.Schema({
    senderId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    receiverId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    content: { type: String }, 
    type: { type: String, default: "text" }, 
    fileUrl: { type: String }, 
    timestamp: { type: Date, default: Date.now }
}, { timestamps: true });

const Message = mongoose.model("Message", messageSchema);


// --- 🔥 SMART PUSH NOTIFICATION HELPER ---
const sendPushNotification = async (receiverId, bodyText, type, senderData, relatedId = "", postImage = "") => {
  try {
    const receiver = await User.findById(receiverId);
    const senderName = senderData.name || "Zobbly User";
    let senderPhotoUrl = formatUrl(senderData.photo);
    if(senderPhotoUrl === "") senderPhotoUrl = null;

    let bigPictureUrl = postImage ? formatUrl(postImage) : senderPhotoUrl;
    if(bigPictureUrl === "") bigPictureUrl = null;

    let title = "Zobbly";
    if (type === 'follow') title = "New Follower";
    if (type === 'like') title = "New Like";
    if (type === 'comment') title = "New Comment";
    if (type === 'message') title = senderName; 
    if (type === 'post') title = `New Post from ${senderName}`;

    if (receiver && receiver.fcmToken) {
      const payload = {
          notification: { title, body: bodyText },
          android: { notification: { icon: 'stock_ticker_update', color: '#7e22ce' } },
          data: { type, relatedId: relatedId ? relatedId.toString() : "", click_action: "FLUTTER_NOTIFICATION_CLICK" }
      };

    // Sirf tabhi image bhejein agar URL sahi ho aur "http" se shuru ho
if (bigPictureUrl && bigPictureUrl.startsWith("http")) {
    payload.notification.image = bigPictureUrl;
    // Android ke liye specific key
    payload.android = {
        notification: {
            icon: 'stock_ticker_update',
            color: '#7e22ce',
            imageUrl: bigPictureUrl // Yahan image URL set karein
        }
    };
}

      await admin.messaging().send({ token: receiver.fcmToken, ...payload });
      console.log(`✅ Notification Sent to ${receiver.name}`);
    }
  } catch (error) { console.log("❌ Notification Error:", error.message); }
};

// ======================= API ROUTES =======================

// Save FCM Token
app.put("/api/user/fcm-token", verifyToken, async (req, res) => {
    try {
        const { fcmToken } = req.body;
        if (!fcmToken) return res.status(400).json({ error: "Token required" });
        await User.findByIdAndUpdate(req.user.id, { fcmToken: fcmToken });
        res.json({ message: "Token Updated" });
    } catch (err) { res.status(500).json({ error: "Error" }); }
});

// ✅ REGISTER ROUTE
app.post("/api/register", async (req, res) => {
  try { 
      const { name, email, password, username, country, language, otp } = req.body; 
      if (!otp) return res.status(400).json({ error: "OTP Required" });

      const validOtp = await Otp.findOne({ email });
      if (!validOtp || validOtp.otp !== otp) return res.status(400).json({ error: "Invalid OTP" });

      const finalUsername = username || email.split('@')[0] + Math.floor(Math.random() * 1000);
      if(await User.findOne({ $or: [{ email }, { username: finalUsername }] })) 
          return res.status(400).json({ error: "User Exists" }); 
      
      const hash = await bcrypt.hash(password, 10); 
      await new User({ name, email, password: hash, username: finalUsername, country, language }).save(); 
      await Otp.deleteOne({ email });
      res.json({ message: "Registered Successfully" }); 
  } catch (err) { res.status(500).json({ error: "Server Error" }); }
});

// ✅ LOGIN ROUTE
app.post("/api/login", async (req, res) => {
  try { 
      const { email, password } = req.body; 
      const user = await User.findOne({ email }); 
      if(!user || !(await bcrypt.compare(password, user.password))) return res.status(400).json({error: "Invalid"}); 
      const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET); 
      res.json({ token, user: { _id: user._id, name: user.name, username: user.username, email: user.email, photo: user.photo, country: user.country, blockedUsers: user.blockedUsers } }); 
  } catch (err) { res.status(500).json({ error: "Server Error" }); }
});

// ✅ SEND OTP ROUTE
app.post("/api/send-otp", async (req, res) => {
  try { 
      const { email, type } = req.body; 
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
        htmlContent: `<p>Your code is: <b>${otpCode}</b></p>`
      }, { headers: { "api-key": process.env.BREVO_API_KEY, "content-type": "application/json" } });

      res.json({ message: "OTP Sent" }); 
  } catch (err) { res.status(500).json({ error: "Email failed" }); }
});

// ✅ VERIFY OTP
app.post("/api/verify-otp", async (req, res) => {
  try { 
      const { email, otp } = req.body; 
      const tempOtp = await Otp.findOne({ email });
      if (tempOtp && tempOtp.otp === otp) return res.json({ message: "Verified" });

      const user = await User.findOne({ email }); 
      if (user && String(user.otp) === String(otp)) return res.json({ message: "Verified" });

      return res.status(400).json({ error: "Invalid OTP" }); 
  } catch (err) { res.status(500).json({ error: "Server Error" }); }
});

app.post("/api/reset-password", async (req, res) => {
  try {
    const { email, newPassword } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(404).json({ error: "User not found" });
    user.password = await bcrypt.hash(newPassword, 10);
    user.otp = undefined; 
    await user.save();
    res.json({ message: "Updated" });
  } catch (err) { res.status(500).json({ error: "Server Error" }); }
});

// --- USER & PROFILE ROUTES ---
app.get("/api/user/profile/:id", async (req, res) => {
    try {
        const user = await User.findById(req.params.id).select("-password -otp");
        const posts = await Post.find({ userId: req.params.id }).populate("userId", "name photo").sort({ createdAt: -1 });
        if (!user) return res.status(404).json({ error: "User not found" });
        res.json({ user, posts });
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

app.put("/api/user/follow/:id", verifyToken, async (req, res) => {
    try {
        const targetId = req.params.id; 
        if(targetId === req.user.id) return res.status(400).json({error: "Cannot follow yourself"});
        
        const targetUser = await User.findById(targetId);
        const me = await User.findById(req.user.id);
        const isFollowing = targetUser.followers.includes(req.user.id);

        if(isFollowing) {
            await User.findByIdAndUpdate(targetId, { $pull: { followers: req.user.id } });
            await User.findByIdAndUpdate(req.user.id, { $pull: { following: targetId } });
            res.json({ status: "unfollowed" });
        } else {
            await User.findByIdAndUpdate(targetId, { $addToSet: { followers: req.user.id } });
            await User.findByIdAndUpdate(req.user.id, { $addToSet: { following: targetId } });
            
            // Notification
            await new Notification({ recipient: targetId, sender: req.user.id, type: 'follow', message: `started following you.` }).save();
            await sendPushNotification(targetId, `${me.name} started following you.`, "follow", me, me._id);
            
            res.json({ status: "followed" });
        }
    } catch(e) { res.status(500).json({error: "Error"}); }
});

app.get("/api/user/followers/:id", verifyToken, async (req, res) => {
    try { const user = await User.findById(req.params.id).populate("followers", "name photo username"); res.json(user.followers); } catch (e) { res.status(500).json({ error: "Error" }); }
});

app.get("/api/user/following/:id", verifyToken, async (req, res) => {
    try { const user = await User.findById(req.params.id).populate("following", "name photo username"); res.json(user.following); } catch (e) { res.status(500).json({ error: "Error" }); }
});

app.put("/api/user/update", verifyToken, async (req, res) => { 
    try { await User.findByIdAndUpdate(req.user.id, req.body); res.json({ message: "Updated" }); } catch(e) { res.status(500).json({error:"Error"}); } 
});

app.post("/api/user/upload-photo", verifyToken, upload.single("photo"), async (req, res) => { 
    if (!req.file) return res.status(400).json({ error: "No file" }); 
    const url = req.file.path; 
    await User.findByIdAndUpdate(req.user.id, { photo: url }); 
    res.json({ photoUrl: url }); 
});

app.get("/api/search", verifyToken, async (req, res) => { 
    const users = await User.find({ name: { $regex: req.query.q, $options: "i" } }).select("name photo username"); 
    res.json(users); 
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
        await User.findByIdAndUpdate(req.params.id, { $inc: { reportCount: 1 } });
        res.json({ message: "Reported" });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// --- 🔥 POST CREATION (FIXED FOR VIDEO & IMAGE) ---
app.post("/api/posts/create", verifyToken, upload.single("postImage"), async (req, res) => {
    try {
        const fileUrl = req.file ? req.file.path : "";
        // Check if uploaded file is video
        const isVideo = req.file ? req.file.mimetype.startsWith('video') : false;

        const newPost = new Post({ 
            userId: req.user.id, 
            content: req.body.content, 
            image: isVideo ? "" : fileUrl,
            video: isVideo ? fileUrl : "",
            category: isVideo ? 'reel' : 'general'
        }); 
        
        await newPost.save();
        
        // Notify followers
        const user = await User.findById(req.user.id);
        if(user && user.followers.length > 0) {
            const notifications = user.followers.map(fId => ({
                recipient: fId, sender: req.user.id, type: 'post',
                message: `added a new post.`, relatedId: newPost._id
            }));
            await Notification.insertMany(notifications);
            
            // Push Notif to all followers (simplified)
            const followers = await User.find({ _id: { $in: user.followers }, fcmToken: { $exists: true } });
            const tokens = followers.map(u => u.fcmToken);
            if(tokens.length > 0) {
                await admin.messaging().sendEachForMulticast({
                    tokens,
                    notification: { title: "New Post", body: `${user.name} posted something new!` }
                });
            }
        }
        res.status(201).json(newPost);
    } catch(e) {
        console.error(e);
        res.status(500).json({error: "Upload Failed"});
    }
});

app.get("/api/posts", verifyToken, async (req, res) => { 
    try {
        const currentUser = await User.findById(req.user.id);
        const posts = await Post.find({ userId: { $nin: currentUser.blockedUsers } })
            .populate("userId", "name photo username country")
            .sort({ createdAt: -1 });
        res.json(posts);
    } catch(e) { res.status(500).json({error: "Error"}); }
});

app.delete("/api/posts/:id", verifyToken, async (req, res) => { 
    await Post.findOneAndDelete({ _id: req.params.id, userId: req.user.id }); 
    res.json({ message: "Deleted" }); 
});

app.put("/api/posts/like/:id", verifyToken, async (req, res) => {
    try {
        const post = await Post.findById(req.params.id);
        if(post.likes.includes(req.user.id)) post.likes.pull(req.user.id);
        else post.likes.push(req.user.id);
        await post.save();
        res.json(post.likes);
    } catch (e) { res.status(500).json({error: "Error"}); }
});

app.post("/api/posts/comment/:id", verifyToken, async (req, res) => {
    try {
        const user = await User.findById(req.user.id);
        const post = await Post.findById(req.params.id);
        post.comments.push({ userId: user._id, userName: user.name, text: req.body.text });
        await post.save();
        res.json(post.comments);
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

app.delete("/api/posts/comment/:postId/:commentId", verifyToken, async (req, res) => {
    const post = await Post.findById(req.params.postId);
    post.comments.id(req.params.commentId).deleteOne();
    await post.save();
    res.json(post.comments);
});

app.get("/api/notifications", verifyToken, async (req, res) => {
    const notifs = await Notification.find({ recipient: req.user.id }).populate("sender", "name photo").sort({createdAt: -1});
    res.json(notifs);
});

app.delete('/api/notifications/:id', verifyToken, async (req, res) => {
    await Notification.findByIdAndDelete(req.params.id);
    res.json({ msg: "Deleted" });
});

// --- CHAT ---
app.get("/api/chat/conversations", verifyToken, async (req, res) => {
    const messages = await Message.find({ $or: [{ senderId: req.user.id }, { receiverId: req.user.id }] }).populate("senderId", "name photo").populate("receiverId", "name photo").sort({ timestamp: -1 });
    const usersMap = new Map(); 
    messages.forEach(msg => { 
        const other = msg.senderId._id.toString() === req.user.id ? msg.receiverId : msg.senderId; 
        if(!usersMap.has(other._id.toString())) usersMap.set(other._id.toString(), { _id: other._id, name: other.name, photo: other.photo }); 
    });
    res.json(Array.from(usersMap.values()));
});

app.get("/api/messages/:otherId", verifyToken, async (req, res) => { 
    const msgs = await Message.find({ $or: [{ senderId: req.user.id, receiverId: req.params.otherId }, { senderId: req.params.otherId, receiverId: req.user.id }] }).sort({ timestamp: 1 }); 
    res.json(msgs); 
});

app.post("/api/messages", verifyToken, async (req, res) => { 
    await new Message({ senderId: req.user.id, receiverId: req.body.receiverId, content: req.body.content }).save(); 
    res.json({ message: "Sent" }); 
});

app.post("/api/messages/upload", verifyToken, upload.single("chatFile"), async (req, res) => { 
    const type = req.file.mimetype.startsWith("video") ? "video" : "image";
    await new Message({ senderId: req.user.id, receiverId: req.body.receiverId, content: "", type, fileUrl: req.file.path }).save(); 
    res.json({ message: "File Sent" }); 
});

app.delete("/api/messages/:id", verifyToken, async (req, res) => { await Message.findByIdAndDelete(req.params.id); res.json({ message: "Deleted" }); });
app.delete("/api/messages/clear/:otherId", verifyToken, async (req, res) => { await Message.deleteMany({ $or: [{ senderId: req.user.id, receiverId: req.params.otherId }, { senderId: req.params.otherId, receiverId: req.user.id }] }); res.json({ message: "Cleared" }); });

// --- JOBS & CLEANUP (Keeping your exact logic) ---
app.get("/api/jobs/mantiks", async (req, res) => { try { const r = await axios.get('https://jsearch.p.rapidapi.com/search', { params: { query: `${req.query.what} in India` }, headers: { 'X-RapidAPI-Key': process.env.RAPID_API_KEY, 'X-RapidAPI-Host': 'jsearch.p.rapidapi.com' } }); res.json({ source: "JSearch", data: r.data.data }); } catch (err) { res.json({ data: [] }); } });
app.get("/api/jobs/google", async (req, res) => { try { const r = await axios.get(`https://serpapi.com/search.json?engine=google_jobs&q=${req.query.q}&location=${req.query.location}&api_key=${process.env.SERP_API_KEY}`); res.json({ source: "Google", data: r.data.jobs_results }); } catch (err) { res.status(500).json({ error: "Error" }); } });

app.get("/api/admin/cleanup-database", async (req, res) => {
    const allUsers = await User.find({}, "_id");
    const validIds = allUsers.map(u => u._id);
    await Post.deleteMany({ userId: { $nin: validIds } });
    res.json({ message: "Cleanup Done" });
});

app.listen(PORT, () => console.log(`🚀 Zobbly Server Running on Port ${PORT}`));
