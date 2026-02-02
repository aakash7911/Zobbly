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

// --- CLOUDINARY SETUP (New) ---
const cloudinary = require('cloudinary').v2;
const { CloudinaryStorage } = require('multer-storage-cloudinary');

const app = express();
const PORT = process.env.PORT || 5000;

// Base Route
app.get('/', (req, res) => {
  res.send("Hello! Server is Running (Zobbly Ultimate v4 with Secure Registration)");
});

// ------------------- CLOUDINARY CONFIGURATION -------------------
// Render ke Environment Variables se ye connect hoga
cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

// Cloudinary Storage Engine
const storage = new CloudinaryStorage({
  cloudinary: cloudinary,
  params: {
    folder: 'zobbly_uploads', // Cloudinary par is naam ka folder banega
    allowed_formats: ['jpg', 'png', 'jpeg', 'mp4', 'pdf'],
    resource_type: 'auto' // Images aur Videos dono ke liye
  },
});

const upload = multer({ storage }); 

// ------------------- MIDDLEWARE -------------------
app.use(express.json());
app.use(cors({
  origin: "*",
  methods: ["GET", "POST", "PUT", "DELETE"],
  allowedHeaders: ["Content-Type", "x-auth-token"]
}));

// ------------------- DATABASE CONNECT -------------------
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log("✅ MongoDB Connected Successfully"))
  .catch((err) => console.log("❌ MongoDB Connection Error:", err));

// --- 🛠️ URL HELPER (Updated for Cloudinary) ---
const formatUrl = (url) => {
  if (!url || url === "") return "";
  if (url.startsWith("http")) return url;
  return `https://zobbly.onrender.com${url.startsWith('/') ? '' : '/'}${url}`;
};

// ======================= 🟢 NEW: REAL-TIME ACTIVITY TRACKER =======================
app.use(async (req, res, next) => {
  const token = req.header("x-auth-token");
  if (token) {
    try {
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      User.findByIdAndUpdate(decoded.id, { lastActive: new Date() }).exec();
    } catch (e) {
      // Token expire ho gaya to ignore karein
    }
  }
  next();
});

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
  otp: { type: String },
  otpExpires: { type: Date },
  experience: [{ company: String, role: String, year: String }],
  reportCount: { type: Number, default: 0 },
  blockedUsers: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
  followers: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
  following: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }],
  lastActive: { type: Date, default: Date.now }
}, { timestamps: true });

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

const Notification = mongoose.model("Notification", notificationSchema);

const postSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  content: { type: String, required: true },
  image: { type: String },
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

const messageSchema = new mongoose.Schema({
  senderId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  receiverId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  content: { type: String },
  type: { type: String, default: "text" },
  fileUrl: { type: String },
  timestamp: { type: Date, default: Date.now }
}, { timestamps: true });

const Message = mongoose.model("Message", messageSchema);

// --- 🔥 CORRECTED SMART PUSH NOTIFICATION HELPER ---
const sendPushNotification = async (receiverId, bodyText, type, senderData, relatedId = "", postImage = "") => {
  try {
    const receiver = await User.findById(receiverId);
    const senderName = senderData.name || "Zobbly User";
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

    const finalRelatedId = relatedId ? relatedId.toString() : "";

    if (receiver && receiver.fcmToken) {
      const notificationPayload = { title: title, body: bodyText };
      if (bigPictureUrl) notificationPayload.image = bigPictureUrl;

      const androidNotification = { icon: 'stock_ticker_update', color: '#7e22ce' };
      if (bigPictureUrl) androidNotification.imageUrl = bigPictureUrl;

      await admin.messaging().send({
        token: receiver.fcmToken,
        notification: notificationPayload,
        android: { notification: androidNotification },
        data: {
          type: type,
          relatedId: finalRelatedId,
          senderName: senderName,
          senderPhoto: senderPhotoUrl || "",
          click_action: "FLUTTER_NOTIFICATION_CLICK"
        }
      });
      console.log(`✅ Notification Sent to ${receiver.name} | Type: ${type}`);
    }
  } catch (error) {
    console.log("❌ Notification Error:", error.message);
  }
};

// ✅ Middleware
const verifyToken = (req, res, next) => {
  const token = req.header("x-auth-token");
  if (!token) return res.status(401).json({ error: "Access Denied" });
  try {
    const verified = jwt.verify(token, process.env.JWT_SECRET);
    req.user = verified;
    next();
  } catch (err) {
    res.status(400).json({ error: "Invalid Token" });
  }
};

// ======================= API ROUTES =======================
app.put("/api/user/fcm-token", verifyToken, async (req, res) => {
  try {
    const { fcmToken } = req.body;
    if (!fcmToken) return res.status(400).json({ error: "Token required" });
    await User.findByIdAndUpdate(req.user.id, { fcmToken: fcmToken });
    res.json({ message: "Token Updated" });
  } catch (err) {
    res.status(500).json({ error: "Error updating token" });
  }
});

app.post("/api/register", async (req, res) => {
  try {
    const { name, email, password, username, country, language, otp } = req.body;
    if (!otp) return res.status(400).json({ error: "OTP is required." });

    const validOtp = await Otp.findOne({ email });
    if (!validOtp || validOtp.otp !== otp) return res.status(400).json({ error: "Invalid or Expired OTP" });

    const finalUsername = username || email.split('@')[0] + Math.floor(Math.random() * 1000);
    if(await User.findOne({ $or: [{ email }, { username: finalUsername }] })) return res.status(400).json({ error: "Email or Username Exists" });

    const hash = await bcrypt.hash(password, 10);
    await new User({ name, email, password: hash, username: finalUsername, country: country || "India", language: language || "en" }).save();
    await Otp.deleteOne({ email });
    res.json({ message: "Registered Successfully" });
  } catch (err) {
    res.status(500).json({ error: "Server Error" });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if(!user || !(await bcrypt.compare(password, user.password))) return res.status(400).json({error: "Invalid"});
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET);
    res.json({ token, user: { _id: user._id, name: user.name, username: user.username, email: user.email, photo: user.photo, country: user.country, blockedUsers: user.blockedUsers } });
  } catch (err) {
    res.status(500).json({ error: "Server Error" });
  }
});

app.post("/api/send-otp", async (req, res) => {
  try {
    const { email, type } = req.body;
    const otpCode = Math.floor(100000 + Math.random() * 900000).toString();
    let subject = "Verification Code", heading = "Verification Code", messageText = "Please use code below.";

    if (type === 'register') {
      if (await User.findOne({ email })) return res.status(400).json({ error: "User already registered." });
      await Otp.findOneAndUpdate({ email }, { otp: otpCode }, { upsert: true });
      subject = "Welcome to Zobbly!";
    } else {
      const user = await User.findOne({ email });
      if (!user) return res.status(404).json({ error: "User not found" });
      user.otp = otpCode; user.otpExpires = Date.now() + 600000;
      await user.save();
    }

    const emailHtml = `<h1>${heading}</h1><p>${messageText}</p><h2>${otpCode}</h2>`;
    await axios.post("https://api.brevo.com/v3/smtp/email", {
      sender: { name: "Zobbly", email: process.env.SENDER_EMAIL },
      to: [{ email }], subject, htmlContent: emailHtml
    }, { headers: { "api-key": process.env.BREVO_API_KEY } });
    res.json({ message: "OTP Sent" });
  } catch (err) {
    res.status(500).json({ error: "Email failed" });
  }
});

app.post("/api/verify-otp", async (req, res) => {
  try {
    const { email, otp } = req.body;
    const tempOtp = await Otp.findOne({ email });
    if (tempOtp && tempOtp.otp === otp) return res.json({ message: "Verified" });
    const user = await User.findOne({ email });
    if (user && String(user.otp) === String(otp)) return res.json({ message: "Verified" });
    return res.status(400).json({ error: "Invalid OTP" });
  } catch (err) {
    res.status(500).json({ error: "Server Error" });
  }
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
  } catch (err) {
    res.status(500).json({ error: "Server Error" });
  }
});

app.get("/api/user/profile/:id", async (req, res) => {
  try {
    const user = await User.findById(req.params.id).select("-password -otp");
    const posts = await Post.find({ userId: req.params.id }).populate("userId", "name photo username").sort({ createdAt: -1 });
    res.json({ user, posts });
  } catch (e) {
    res.status(500).json({ error: "Error" });
  }
});

app.put("/api/user/follow/:id", verifyToken, async (req, res) => {
  try {
    const targetId = req.params.id, myId = req.user.id;
    if(targetId === myId) return res.status(400).json({error: "Cannot follow yourself"});
    const targetUser = await User.findById(targetId), me = await User.findById(myId);
    const isFollowing = targetUser.followers.some(id => id.toString() === myId);
    let status = "";

    if(isFollowing) {
      await User.findByIdAndUpdate(targetId, { $pull: { followers: myId } });
      await User.findByIdAndUpdate(myId, { $pull: { following: targetId } });
      status = "unfollowed";
    } else {
      await User.findByIdAndUpdate(targetId, { $addToSet: { followers: myId } });
      await User.findByIdAndUpdate(myId, { $addToSet: { following: targetId } });
      status = "followed";
      await new Notification({ recipient: targetId, sender: myId, type: 'follow', message: `${me.name} started following you.`, relatedId: myId }).save();
      await sendPushNotification(targetId, `${me.name} started following you.`, "follow", me, me._id);
    }
    res.json({ status });
  } catch(e) {
    res.status(500).json({error: "Error"});
  }
});

app.get("/api/user/followers/:id", verifyToken, async (req, res) => {
  const user = await User.findById(req.params.id).populate("followers", "name username photo headline");
  res.json(user.followers);
});

app.get("/api/user/following/:id", verifyToken, async (req, res) => {
  const user = await User.findById(req.params.id).populate("following", "name username photo headline");
  res.json(user.following);
});

app.put("/api/user/update", verifyToken, async (req, res) => {
  await User.findByIdAndUpdate(req.user.id, { name: req.body.name, headline: req.body.headline });
  res.json({ message: "Updated" });
});

app.delete("/api/user/delete", verifyToken, async (req, res) => {
  const userId = req.user.id;
  await Post.deleteMany({ userId });
  await Post.updateMany({}, { $pull: { likes: userId, comments: { userId } } });
  await User.updateMany({}, { $pull: { followers: userId, following: userId, blockedUsers: userId } });
  await Message.deleteMany({ $or: [{ senderId: userId }, { receiverId: userId }] });
  await Notification.deleteMany({ $or: [{ recipient: userId }, { sender: userId }] });
  await User.findByIdAndDelete(userId);
  res.json({ message: "Deleted" });
});

app.post("/api/user/upload-photo", verifyToken, upload.single("photo"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "No file" });
  await User.findByIdAndUpdate(req.user.id, { photo: req.file.path });
  res.json({ photoUrl: req.file.path });
});

app.get("/api/search", verifyToken, async (req, res) => {
  const users = await User.find({ 
    $or: [{ name: { $regex: req.query.q, $options: "i" } }, { username: { $regex: req.query.q, $options: "i" } }],
    _id: { $ne: req.user.id } 
  }).select("name photo username");
  res.json(users);
});

app.put('/api/user/block/:id', verifyToken, async (req, res) => {
  const targetId = req.params.id, myId = req.user.id;
  const target = await User.findById(targetId);
  if (target.username === "zobbly.com") return res.status(400).json({ msg: "Cannot block Admin" });

  const me = await User.findById(myId);
  if (me.blockedUsers.includes(targetId)) {
    await User.findByIdAndUpdate(myId, { $pull: { blockedUsers: targetId } });
    res.json({ status: 'unblocked' });
  } else {
    await User.findByIdAndUpdate(myId, { $addToSet: { blockedUsers: targetId }, $pull: { following: targetId } });
    await User.findByIdAndUpdate(targetId, { $pull: { followers: myId } });
    res.json({ status: 'blocked' });
  }
});

// --- POSTS ---
app.post("/api/posts/create", verifyToken, upload.single("postImage"), async (req, res) => {
  const img = req.file ? req.file.path : "";
  const newPost = await new Post({ userId: req.user.id, content: req.body.content, image: img }).save();
  const user = await User.findById(req.user.id);

  if (user.username === "zobbly.com") {
    const all = await User.find({ _id: { $ne: req.user.id }, fcmToken: { $exists: true } });
    const tokens = all.map(u => u.fcmToken);
    if(tokens.length) await admin.messaging().sendEachForMulticast({ tokens, notification: { title: "Admin Post", body: req.body.content } });
  }
  res.json(newPost);
});

app.get("/api/posts", verifyToken, async (req, res) => {
  const me = await User.findById(req.user.id);
  const posts = await Post.find({ userId: { $nin: me.blockedUsers } }).populate("userId", "name photo country").sort({ createdAt: -1 });
  res.json(posts);
});

app.put("/api/posts/like/:id", verifyToken, async (req, res) => {
  const post = await Post.findById(req.params.id);
  const me = await User.findById(req.user.id);
  if(post.likes.includes(req.user.id)) post.likes.pull(req.user.id);
  else {
    post.likes.push(req.user.id);
    await sendPushNotification(post.userId, `${me.name} liked your post.`, "like", me, post._id, post.image);
  }
  await post.save();
  res.json(post.likes);
});

app.post("/api/posts/comment/:id", verifyToken, async (req, res) => {
  const me = await User.findById(req.user.id);
  const post = await Post.findById(req.params.id);
  post.comments.push({ userId: me._id, userName: me.name, text: req.body.text });
  await post.save();
  await sendPushNotification(post.userId, `${me.name} commented.`, "comment", me, post._id, post.image);
  res.json(post.comments);
});

// --- MESSAGES ---
app.get("/api/messages/:otherId", verifyToken, async (req, res) => {
  const msgs = await Message.find({ $or: [{ senderId: req.user.id, receiverId: req.params.otherId }, { senderId: req.params.otherId, receiverId: req.user.id }] }).sort({ timestamp: 1 });
  res.json(msgs);
});

app.post("/api/messages", verifyToken, async (req, res) => {
  const msg = await new Message({ senderId: req.user.id, receiverId: req.body.receiverId, content: req.body.content }).save();
  const me = await User.findById(req.user.id);
  await sendPushNotification(req.body.receiverId, `${me.name}: ${req.body.content}`, "message", me, me._id);
  res.json(msg);
});

// --- CLEANUP ---
app.get("/api/admin/cleanup-database", async (req, res) => {
  const users = await User.find({}, "_id");
  const ids = users.map(u => u._id);
  await Post.deleteMany({ userId: { $nin: ids } });
  await Message.deleteMany({ $or: [{ senderId: { $nin: ids } }, { receiverId: { $nin: ids } }] });
  res.json({ message: "Cleanup done" });
});

app.listen(PORT, () => console.log(`🚀 Zobbly Server Running on Port ${PORT}`));
