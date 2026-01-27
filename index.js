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

//const upload = multer({ storage }); // Ab files Cloudinary par jayengi
// Multer limit: 50MB tak allow karega
const upload = multer({ 
    storage,
    limits: { fileSize: 50 * 1024 * 1024 } 
});

// Middleware limits: Express ko badi JSON body allow karne ke liye
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));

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
    // Agar Cloudinary ka link hai (http se shuru hota hai), to waisa hi rehne do
    if (url.startsWith("http")) return url; 
    // Fallback for old images (though render deletes them)
    return `https://zobbly.onrender.com${url.startsWith('/') ? '' : '/'}${url}`; 
};

// ======================= 🟢 NEW: REAL-TIME ACTIVITY TRACKER =======================
// Ye middleware har request par user ka lastActive time update karega
app.use(async (req, res, next) => {
    const token = req.header("x-auth-token");
    if (token) {
        try {
            // Verify token to get user ID
            const decoded = jwt.verify(token, process.env.JWT_SECRET);
            // Update lastActive time in background (await nahi lagaya taki fast rahe)
            User.findByIdAndUpdate(decoded.id, { lastActive: new Date() }).exec();
        } catch (e) {
            // Token expire ho gaya to ignore karein
        }
    }
    next();
});
// ==============================================================================

// ======================= SCHEMAS =======================

// 1. User Schema (Updated with lastActive)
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
  
  // ✅ NEW FIELD: Last Active Time
  lastActive: { type: Date, default: Date.now }
}, { timestamps: true });

const User = mongoose.model("User", userSchema);

// ✅ NEW OTP SCHEMA (For verifying email BEFORE account creation)
// Ye schema temporary OTP store karega jo 10 minute baad delete ho jayega
const otpSchema = new mongoose.Schema({
    email: { type: String, required: true },
    otp: { type: String, required: true },
    createdAt: { type: Date, default: Date.now, expires: 600 } // 600 seconds = 10 mins
});
const Otp = mongoose.model("Otp", otpSchema);

// 2. Notification Schema
const notificationSchema = new mongoose.Schema({
    recipient: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    sender: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true }, 
    type: { type: String, required: true }, 
    message: { type: String },
    relatedId: { type: String }, 
    isRead: { type: Boolean, default: false }
}, { timestamps: true });

const Notification = mongoose.model("Notification", notificationSchema);

// 3. Post Schema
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

// 4. Message Schema (Timestamps enabled)
const messageSchema = new mongoose.Schema({
    senderId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    receiverId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    content: { type: String }, 
    type: { type: String, default: "text" }, 
    fileUrl: { type: String }, 
    // timestamp field pehle se hai, isse frontend date/time dikhayega
    timestamp: { type: Date, default: Date.now }
}, { timestamps: true }); // timestamps: true ensures createdAt is also handled

const Message = mongoose.model("Message", messageSchema);


// --- 🔥 SMART PUSH NOTIFICATION HELPER ---
/*const sendPushNotification = async (receiverId, bodyText, type, senderData, relatedId = "", postImage = "") => {
  try {
    const receiver = await User.findById(receiverId);
    
    // Sender Details
    const senderName = senderData.name || "Zobbly User";
    
    // 1. Sender Photo (Chota Icon)
    const senderPhotoUrl = formatUrl(senderData.photo);
    
    // 2. Main Image (Notification me badi dikhegi)
    const bigPictureUrl = postImage ? formatUrl(postImage) : senderPhotoUrl;

    let title = "Zobbly";
    if (type === 'follow') title = "New Follower";
    if (type === 'like') title = "New Like";
    if (type === 'comment') title = "New Comment";
    if (type === 'message') title = senderName; 
    if (type === 'post') title = `New Post from ${senderName}`;

    const finalRelatedId = relatedId ? relatedId.toString() : "";

    if (receiver && receiver.fcmToken) {
      await admin.messaging().send({
        token: receiver.fcmToken,
        notification: {
          title: title,
          body: bodyText,
          image: bigPictureUrl,
        },
        android: {
            notification: {
                imageUrl: bigPictureUrl,
                icon: 'stock_ticker_update', 
                color: '#7e22ce' 
            }
        },
        data: {
          type: type, 
          relatedId: finalRelatedId, 
          senderName: senderName,
          senderPhoto: senderPhotoUrl, 
          click_action: "FLUTTER_NOTIFICATION_CLICK"
        }
      });
      console.log(`✅ Notification Sent to ${receiver.name} | Type: ${type}`);
    }
  } catch (error) {
    console.log("❌ Notification Error:", error.message);
  }
};*/

// --- 🔥 CORRECTED SMART PUSH NOTIFICATION HELPER ---
const sendPushNotification = async (receiverId, bodyText, type, senderData, relatedId = "", postImage = "") => {
  try {
    const receiver = await User.findById(receiverId);
    
    // Sender Details
    const senderName = senderData.name || "Zobbly User";
    
    // 1. Sender Photo
    let senderPhotoUrl = formatUrl(senderData.photo);
    if (senderPhotoUrl === "") senderPhotoUrl = null; // Fix: Empty string nahi, null bhejo

    // 2. Main Image Logic
    let bigPictureUrl = postImage ? formatUrl(postImage) : senderPhotoUrl;
    if (bigPictureUrl === "") bigPictureUrl = null; // Fix: Empty string allow mat karo

    let title = "Zobbly";
    if (type === 'follow') title = "New Follower";
    if (type === 'like') title = "New Like";
    if (type === 'comment') title = "New Comment";
    if (type === 'message') title = senderName; 
    if (type === 'post') title = `New Post from ${senderName}`;

    const finalRelatedId = relatedId ? relatedId.toString() : "";

    if (receiver && receiver.fcmToken) {
      
      // Notification Object Banao
      const notificationPayload = {
          title: title,
          body: bodyText,
      };

      // Sirf tab image add karo jab URL valid ho (null na ho)
      if (bigPictureUrl) {
          notificationPayload.image = bigPictureUrl;
      }

      // Android Config Object
      const androidNotification = {
          icon: 'stock_ticker_update', 
          color: '#7e22ce' 
      };

      // Sirf tab imageUrl add karo jab URL valid ho
      if (bigPictureUrl) {
          androidNotification.imageUrl = bigPictureUrl;
      }

      await admin.messaging().send({
        token: receiver.fcmToken,
        notification: notificationPayload,
        android: {
            notification: androidNotification
        },
        data: {
          type: type, 
          relatedId: finalRelatedId, 
          senderName: senderName,
          senderPhoto: senderPhotoUrl || "", // Data me empty string chalega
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
  } catch (err) { res.status(400).json({ error: "Invalid Token" }); }
};

// ======================= API ROUTES =======================

// Save FCM Token
app.put("/api/user/fcm-token", verifyToken, async (req, res) => {
    try {
        const { fcmToken } = req.body;
        if (!fcmToken) return res.status(400).json({ error: "Token required" });
        await User.findByIdAndUpdate(req.user.id, { fcmToken: fcmToken });
        console.log(`✅ FCM Token Updated for User: ${req.user.id}`);
        res.json({ message: "Token Updated" });
    } catch (err) { res.status(500).json({ error: "Error updating token" }); }
});

// ✅ REGISTER ROUTE (UPDATED with OTP Verification)
app.post("/api/register", async (req, res) => {
  try { 
      // User se OTP bhi lenge
      const { name, email, password, username, country, language, otp } = req.body; 

      // 1. Check if OTP is provided
      if (!otp) {
          return res.status(400).json({ error: "OTP is required. Please verify email first." });
      }

      // 2. Verify OTP from Temporary Database (Otp Schema)
      const validOtp = await Otp.findOne({ email });
      if (!validOtp || validOtp.otp !== otp) {
          return res.status(400).json({ error: "Invalid or Expired OTP" });
      }

      // 3. Normal Registration Logic
      const finalUsername = username || email.split('@')[0] + Math.floor(Math.random() * 1000);
      if(await User.findOne({ $or: [{ email }, { username: finalUsername }] })) 
          return res.status(400).json({ error: "Email or Username Exists" }); 
      
      const hash = await bcrypt.hash(password, 10); 
      await new User({ 
          name, email, password: hash, 
          username: finalUsername, 
          country: country || "India", 
          language: language || "en" 
      }).save(); 

      // 4. Delete OTP after successful registration
      await Otp.deleteOne({ email });

      res.json({ message: "Registered Successfully" }); 
  } catch (err) { 
      console.error(err);
      res.status(500).json({ error: "Server Error" }); 
  }
});

app.post("/api/login", async (req, res) => {
  try { 
      const { email, password } = req.body; 
      const user = await User.findOne({ email }); 
      if(!user || !(await bcrypt.compare(password, user.password))) return res.status(400).json({error: "Invalid"}); 
      
      const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET); 
      res.json({ 
          token, 
          user: { 
              _id: user._id, 
              name: user.name, 
              username: user.username, 
              email: user.email, 
              photo: user.photo, 
              country: user.country,
              blockedUsers: user.blockedUsers 
          } 
      }); 
  } catch (err) { res.status(500).json({ error: "Server Error" }); }
});

// ✅ SEND OTP ROUTE (UPDATED for Registration)
app.post("/api/send-otp", async (req, res) => {
  try { 
      const { email, type } = req.body; 
      const otpCode = Math.floor(100000 + Math.random() * 900000).toString(); 

      let subject = "Verification Code";
      let heading = "Verification Code";
      let messageText = "Please use the code below to verify your identity.";

      // Logic check for REGISTER vs FORGOT PASSWORD
      if (type === 'register') {
          // Check if user already exists
          const existingUser = await User.findOne({ email });
          if (existingUser) return res.status(400).json({ error: "User already registered. Please Login." });

          // Save to Temporary OTP collection (Upsert: Create new or update existing)
          await Otp.findOneAndUpdate(
              { email }, 
              { otp: otpCode }, 
              { upsert: true, new: true, setDefaultsOnInsert: true }
          );

          subject = "Welcome to Zobbly! Verify your account";
          heading = "Verify Your Account";
          messageText = "Welcome to Zobbly! Use the OTP below to complete your registration.";

      } else {
          // EXISTING Logic for Forgot Password (requires User to exist)
          const user = await User.findOne({ email });
          if (!user) return res.status(404).json({ error: "User not found" }); 
          
          user.otp = otpCode; 
          user.otpExpires = Date.now() + 10 * 60 * 1000; 
          await user.save(); 

          if (type === 'forgot') {
              subject = "Reset Password Request - Zobbly";
              heading = "Reset Your Password";
              messageText = "We received a request to reset your password. Use the code below to proceed.";
          }
      }

      const logoUrl = "https://i.ibb.co/wZs0mpp2/screenshot-2025-11-25-at-10-24-21-pm-removebg-preview.png";

      const emailHtml = `
        <div style="font-family: 'Helvetica Neue', Arial, sans-serif; background-color: #f4f4f7; padding: 40px 20px; max-width: 600px; margin: 0 auto;">
            <div style="background-color: #ffffff; padding: 40px; border-radius: 12px; box-shadow: 0 4px 15px rgba(0,0,0,0.05); text-align: center;">
                <img src="${logoUrl}" alt="Zobbly Logo" style="width: 80px; margin-bottom: 20px;">
                <h2 style="color: #333333; margin-bottom: 10px; font-size: 24px; font-weight: 700;">${heading}</h2>
                <p style="color: #666666; font-size: 16px; line-height: 1.5; margin-bottom: 30px;">${messageText}</p>
                <div style="background-color: #f0fdf4; border: 1px solid #dcfce7; color: #166534; font-size: 32px; font-weight: bold; letter-spacing: 5px; padding: 15px; border-radius: 8px; display: inline-block; margin-bottom: 30px;">${otpCode}</div>
                <p style="color: #999999; font-size: 12px; margin-top: 20px;">This code is valid for 10 minutes. If you verify this request, please ignore this email.</p>
                <hr style="border: none; border-top: 1px solid #eeeeee; margin: 30px 0;">
                <p style="color: #cccccc; font-size: 11px;">&copy; ${new Date().getFullYear()} Zobbly Network. All rights reserved.</p>
            </div>
        </div>`;

      await axios.post("https://api.brevo.com/v3/smtp/email", {
        sender: { name: "Zobbly", email: process.env.SENDER_EMAIL },
        to: [{ email: email }],
        subject: subject,
        htmlContent: emailHtml
      }, {
        headers: { "accept": "application/json", "api-key": process.env.BREVO_API_KEY, "content-type": "application/json" }
      });
      res.json({ message: "OTP Sent" }); 
  } catch (err) { 
      console.error(err);
      res.status(500).json({ error: "Email failed" }); 
  }
});

// Verify OTP (General - Can be used for UI validation)
app.post("/api/verify-otp", async (req, res) => {
  try { 
      const { email, otp } = req.body; 
      
      // Check in Temp OTP first (Registration case)
      const tempOtp = await Otp.findOne({ email });
      if (tempOtp && tempOtp.otp === otp) {
          return res.json({ message: "Verified" });
      }

      // Check in User DB (Forgot Password case)
      const user = await User.findOne({ email }); 
      if (user && String(user.otp) === String(otp)) {
           return res.json({ message: "Verified" }); 
      }

      return res.status(400).json({ error: "Invalid OTP" }); 
  } catch (err) { res.status(500).json({ error: "Server Error" }); }
});

app.post("/api/reset-password", async (req, res) => {
  try {
    const { email, newPassword } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(404).json({ error: "User not found" });
    const hash = await bcrypt.hash(newPassword, 10);
    user.password = hash;
    user.otp = undefined; 
    await user.save();
    res.json({ message: "Updated" });
  } catch (err) { res.status(500).json({ error: "Server Error" }); }
});

// Profile
app.get("/api/user/profile/:id", async (req, res) => {
    try {
        const user = await User.findById(req.params.id).select("-password -otp");
        const posts = await Post.find({ userId: req.params.id })
            .populate("userId", "name photo headline username country")
            .populate("comments.userId", "name photo username")
            .sort({ createdAt: -1 });
        if (!user) return res.status(404).json({ error: "User not found" });
        // user object now includes lastActive
        res.json({ user, posts });
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

// ✅ FOLLOW/UNFOLLOW
app.put("/api/user/follow/:id", verifyToken, async (req, res) => {
    try {
        const targetId = req.params.id; 
        const myId = req.user.id;        
        
        if(targetId === myId) return res.status(400).json({error: "Cannot follow yourself"});
        
        const targetUser = await User.findById(targetId);
        const me = await User.findById(myId);

        if (!targetUser || !me) return res.status(404).json({error: "User not found"});

        const isFollowing = targetUser.followers.some(id => id.toString() === myId);
        let status = "";

        if(isFollowing) {
            // UNFOLLOW
            await User.findByIdAndUpdate(targetId, { $pull: { followers: myId } });
            await User.findByIdAndUpdate(myId, { $pull: { following: targetId } });
            status = "unfollowed";
        } else {
            // FOLLOW
            await User.findByIdAndUpdate(targetId, { $addToSet: { followers: myId } });
            await User.findByIdAndUpdate(myId, { $addToSet: { following: targetId } });
            status = "followed";

            // 1. Database Notification
            const existingNotif = await Notification.findOne({ recipient: targetId, sender: myId, type: 'follow' });
            if (!existingNotif) {
                await new Notification({ 
                    recipient: targetId, sender: myId, type: 'follow', 
                    message: `${me.name} started following you.`, relatedId: myId 
                }).save();
            }
            
            // 2. 🔥 PUSH NOTIFICATION
            await sendPushNotification(targetId, `${me.name} started following you.`, "follow", me, me._id);
        }
        const updatedTarget = await User.findById(targetId);
        res.json({ status: status, followersCount: updatedTarget.followers.length });

    } catch(e) { 
        console.error(e);
        res.status(500).json({error: "Error"}); 
    }
});

// --- ✅ NEW ADDED: Get Followers List ---
app.get("/api/user/followers/:id", verifyToken, async (req, res) => {
    try {
        const user = await User.findById(req.params.id).populate("followers", "name username photo headline");
        if (!user) return res.status(404).json({ error: "User not found" });
        res.json(user.followers);
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

// --- ✅ NEW ADDED: Get Following List ---
app.get("/api/user/following/:id", verifyToken, async (req, res) => {
    try {
        const user = await User.findById(req.params.id).populate("following", "name username photo headline");
        if (!user) return res.status(404).json({ error: "User not found" });
        res.json(user.following);
    } catch (e) { res.status(500).json({ error: "Error" }); }
});

// User Actions
app.put("/api/user/update", verifyToken, async (req, res) => { try { await User.findByIdAndUpdate(req.user.id, { name: req.body.name, headline: req.body.headline }); res.json({ message: "Updated" }); } catch(e) { res.status(500).json({error:"Error"}); } });

// --- 🔥 UPDATED DELETE ACCOUNT ROUTE (CLEANS UP ALL DATA) ---
app.delete("/api/user/delete", verifyToken, async (req, res) => {
    try {
        const userId = req.user.id;

        // 1. Delete all posts by this user
        await Post.deleteMany({ userId: userId });

        // 2. Remove user's likes from ALL posts (using $pull)
        await Post.updateMany(
            { likes: userId }, 
            { $pull: { likes: userId } }
        );

        // 3. Remove user's comments from ALL posts
        await Post.updateMany(
            {},
            { $pull: { comments: { userId: userId } } }
        );

        // 4. Remove user from others' followers, following, and blocked lists
        await User.updateMany(
            {},
            { 
                $pull: { 
                    followers: userId, 
                    following: userId,
                    blockedUsers: userId
                } 
            }
        );

        // 5. Delete Messages (Sent or Received)
        await Message.deleteMany({ $or: [{ senderId: userId }, { receiverId: userId }] });

        // 6. Delete Notifications
        await Notification.deleteMany({ $or: [{ recipient: userId }, { sender: userId }] });

        // 7. Finally Delete User Account
        await User.findByIdAndDelete(userId);

        res.json({ message: "Account and all associated data deleted successfully" });
    } catch(e) {
        console.error(e);
        res.status(500).json({error:"Server Error"});
    }
});

app.get("/api/user/backup", verifyToken, async (req, res) => { try { const user = await User.findById(req.user.id); const posts = await Post.find({ userId: req.user.id }); const messages = await Message.find({ $or: [{ senderId: req.user.id }, { receiverId: req.user.id }] }); res.json({ user, posts, messages }); } catch(e) { res.status(500).json({error:"Error"}); } });
app.post("/api/user/add-experience", verifyToken, async (req, res) => { await User.findByIdAndUpdate(req.body.userId, { $push: { experience: req.body.experienceData } }); res.json({ message: "Added" }); });
app.put("/api/user/experience/:expId", verifyToken, async (req, res) => { const user = await User.findById(req.user.id); const exp = user.experience.id(req.params.expId); if(exp){ exp.company = req.body.company; exp.role = req.body.role; exp.year = req.body.year; await user.save(); res.json({ message: "Updated" }); } });
app.delete("/api/user/experience/:expId", verifyToken, async (req, res) => { const user = await User.findById(req.user.id); user.experience.pull(req.params.expId); await user.save(); res.json({ message: "Deleted" }); });

// ✅ PROFILE PHOTO UPLOAD
app.post("/api/user/upload-photo", verifyToken, upload.single("photo"), async (req, res) => { 
    if (!req.file) return res.status(400).json({ error: "No file" }); 
    const url = req.file.path; 
    await User.findByIdAndUpdate(req.user.id, { photo: url }); 
    res.json({ photoUrl: url }); 
});

app.get("/api/search", verifyToken, async (req, res) => { const users = await User.find({ $or: [ { name: { $regex: req.query.q, $options: "i" } }, { username: { $regex: req.query.q, $options: "i" } } ], _id: { $ne: req.user.id } }).select("name photo email username"); res.json(users); });

// --- ✅ BLOCK/UNBLOCK USER ROUTE (UPDATED with Admin Protection) ---
app.put('/api/user/block/:id', verifyToken, async (req, res) => {
    try {
        const userToBlockId = req.params.id;
        const myId = req.user.id;

        console.log(`👉 Request: User ${myId} wants to Block/Unblock ${userToBlockId}`);

        if (userToBlockId === myId) {
            return res.status(400).json({ msg: "Cannot block yourself" });
        }

        // ✅ NEW: Check if target is Admin (zobbly.com)
        const userToBlock = await User.findById(userToBlockId).select("username");
        if (userToBlock && userToBlock.username === "zobbly.com") {
             return res.status(400).json({ msg: "You cannot block the Administrator." });
        }

        const currentUser = await User.findById(myId).lean(); 

        if (!currentUser) {
            console.log("❌ Current User Not Found in DB");
            return res.status(404).json({ msg: "You not found" });
        }

        const blockedList = currentUser.blockedUsers || [];
        const isAlreadyBlocked = blockedList.some(id => id.toString() === userToBlockId);

        console.log(`❓ Is Already Blocked? ${isAlreadyBlocked}`);

        if (isAlreadyBlocked) {
            // UNBLOCK LOGIC
            console.log("🔓 Action: Unblocking...");
            
            await User.findByIdAndUpdate(myId, {
                $pull: { blockedUsers: userToBlockId }
            });

            console.log("✅ Unblocked Successfully");
            return res.json({ status: 'unblocked', msg: "User Unblocked" });

        } else {
            // BLOCK LOGIC
            console.log("🚫 Action: Blocking...");

            await User.findByIdAndUpdate(myId, {
                $addToSet: { blockedUsers: userToBlockId },
                $pull: { following: userToBlockId }
            });

            await User.findByIdAndUpdate(userToBlockId, {
                $pull: { followers: myId }
            });

            console.log("✅ Blocked Successfully");
            return res.json({ status: 'blocked', msg: "User Blocked" });
        }

    } catch (err) {
        console.error("💥 BLOCK API CRASHED:", err.message);
        if (!res.headersSent) {
            return res.status(500).json({ msg: "Server Error", error: err.message });
        }
    }
});

// --- ✅ REPORT ROUTE (UPDATED with Admin Protection) ---
app.post('/api/user/report/:id', verifyToken, async (req, res) => {
    try {
        const targetUser = await User.findById(req.params.id);
        if (!targetUser) return res.status(404).json({ error: "User not found" });
        
        // ✅ NEW: Prevent Reporting Admin
        if (targetUser.username === "zobbly.com") {
             return res.status(403).json({ error: "Admin cannot be reported" });
        }

        targetUser.reportCount += 1;
        await targetUser.save();
        if (targetUser.reportCount >= 50) {
            await User.findByIdAndDelete(targetUser._id);
            await Post.deleteMany({ userId: targetUser._id });
            await Message.deleteMany({ $or: [{ senderId: targetUser._id }, { receiverId: targetUser._id }] });
            return res.json({ message: "User banned due to excessive reports." });
        }
        res.json({ message: "User reported." });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/posts/report/:id', verifyToken, async (req, res) => {
    try {
        const post = await Post.findById(req.params.id);
        if (!post) return res.status(404).json({ error: "Post not found" });
        if (post.reportedBy.includes(req.user.id)) return res.status(400).json({ error: "Already reported" });
        
        // Optional: Admin ki Post bhi report nahi honi chahiye
        const postOwner = await User.findById(post.userId);
        if (postOwner && postOwner.username === "zobbly.com") {
            return res.status(403).json({ error: "Admin content cannot be reported" });
        }

        post.reportedBy.push(req.user.id);
        await post.save();
        
        if (postOwner) {
            postOwner.reportCount += 1;
            await postOwner.save();
            if (postOwner.reportCount >= 50) {
                await User.findByIdAndDelete(postOwner._id);
                await Post.deleteMany({ userId: postOwner._id });
                return res.json({ message: "User banned." });
            }
        }
        res.json({ message: "Report submitted." });
    } catch (err) { res.status(500).json({ error: err.message }); }
});

// --- FEED & POSTS ---

// ✅ POST CREATION (Cloudinary Enabled)
/*app.post("/api/posts/create", verifyToken, upload.single("postImage"), async (req, res) => {
    try {
        const img = req.file ? req.file.path : "";
        const newPost = new Post({ userId: req.user.id, content: req.body.content, image: img }); 
        await newPost.save();
        
        const user = await User.findById(req.user.id);
        
        // --- DB NOTIFICATION ---
        if(user.followers.length > 0) {
            const notifications = user.followers.map(followerId => ({
                recipient: followerId, sender: req.user.id, type: 'post',
                message: `added a new post.`, relatedId: newPost._id
            }));
            await Notification.insertMany(notifications);
        }*/app.post("/api/posts/create", verifyToken, upload.single("postImage"), async (req, res) => {
    try {
        const fileUrl = req.file ? req.file.path : "";
        // Check karein ki file video hai ya image
        const isVideo = req.file ? req.file.mimetype.startsWith('video') : false;

        const newPost = new Post({ 
            userId: req.user.id, 
            content: req.body.content, 
            image: isVideo ? "" : fileUrl, // Agar video hai toh image empty
            video: isVideo ? fileUrl : ""  // Agar video hai toh video field mein path
        }); 
        
        await newPost.save();
        
        // Notifications logic (Optional - jaisa aapke code mein tha)
        const user = await User.findById(req.user.id);
        if(user && user.followers.length > 0) {
            const notifications = user.followers.map(fId => ({
                recipient: fId, sender: req.user.id, type: 'post',
                message: `added a new post.`, relatedId: newPost._id
            }));
            await Notification.insertMany(notifications);
        }

        res.status(201).json(newPost);
    } catch(e) {
        console.error(e);
   

        // --- 🔴 SMART PUSH NOTIFICATION ---
        try {
            let tokens = [];

            if (user.username === "zobbly.com") {
                console.log("📢 zobbly.com posted! Preparing Global Broadcast...");
                const allUsers = await User.find({ 
                    _id: { $ne: req.user.id }, 
                    fcmToken: { $exists: true, $ne: "" } 
                });
                tokens = allUsers.map(u => u.fcmToken);
            } else {
                const followers = await User.find({ 
                    _id: { $in: user.followers }, 
                    fcmToken: { $exists: true, $ne: "" } 
                });
                tokens = followers.map(u => u.fcmToken);
            }

            if (tokens.length > 0) {
                const senderPhotoUrl = formatUrl(user.photo);
                const postImageUrl = formatUrl(img); 

                const message = {
                    notification: {
                        title: `New Post from ${user.name}`,
                        body: req.body.content || "Check out this new post!",
                        image: postImageUrl || senderPhotoUrl 
                    },
                    android: {
                        notification: {
                            imageUrl: postImageUrl || senderPhotoUrl,
                            icon: 'stock_ticker_update',
                            color: '#7e22ce'
                        }
                    },
                    data: {
                        type: "post",
                        relatedId: newPost._id.toString(),
                        click_action: "FLUTTER_NOTIFICATION_CLICK"
                    },
                    tokens: tokens
                };
                
                const response = await admin.messaging().sendEachForMulticast(message);
                console.log(`✅ Post Notification sent to ${response.successCount} devices.`);
            }
        } catch (pushErr) {
            console.log("❌ Post Push Error:", pushErr.message);
        }

        res.json(newPost);
    } catch(e) { res.status(500).json({error: "Error"}); }
});

app.get("/api/posts", verifyToken, async (req, res) => { 
    try {
        const currentUser = await User.findById(req.user.id);
        if(!currentUser) return res.status(404).json({error: "User not found"});
        const myCountry = currentUser.country || "India"; 
        
        const blockedList = currentUser.blockedUsers || [];
        
        let posts = await Post.find({ userId: { $nin: blockedList } })
            .populate("userId", "name photo headline username country")
            .populate("comments.userId", "name photo username") 
            .sort({ createdAt: -1 }); 
        posts.sort((a, b) => {
            if (!a.userId || !b.userId) return 0;
            const aIsLocal = a.userId.country === myCountry;
            const bIsLocal = b.userId.country === myCountry;
            if (aIsLocal && !bIsLocal) return -1; 
            if (!aIsLocal && bIsLocal) return 1;  
            return 0; 
        });
        res.json(posts);
    } catch(e) { console.error(e); res.status(500).json({error: "Error"}); }
});

app.get("/api/my-posts", verifyToken, async (req, res) => { const posts = await Post.find({ userId: req.user.id }).sort({ createdAt: -1 }); res.json(posts); });
app.delete("/api/posts/:id", verifyToken, async (req, res) => { await Post.findOneAndDelete({ _id: req.params.id, userId: req.user.id }); res.json({ message: "Deleted" }); });

// ✅ LIKE ROUTE 
app.put("/api/posts/like/:id", verifyToken, async (req, res) => {
    try {
        const post = await Post.findById(req.params.id);
        const me = await User.findById(req.user.id);
        if(post.likes.includes(req.user.id)) { post.likes.pull(req.user.id); } 
        else { 
            post.likes.push(req.user.id);
            if(post.userId.toString() !== req.user.id) {
                await new Notification({ recipient: post.userId, sender: req.user.id, type: 'like', message: 'liked your post.', relatedId: post._id }).save();
                
                await sendPushNotification(post.userId, `${me.name} liked your post.`, "like", me, post._id, post.image);
            }
        }
        await post.save(); res.json(post.likes);
    } catch (e) { res.status(500).json({error: "Error"}); }
});

// ✅ COMMENT ROUTE
app.post("/api/posts/comment/:id", verifyToken, async (req, res) => {
    try {
        const user = await User.findById(req.user.id); 
        const post = await Post.findById(req.params.id);
        post.comments.push({ userId: user._id, userName: user.name, text: req.body.text }); 
        await post.save();
        await post.populate("comments.userId", "name photo username");
        if(post.userId.toString() !== req.user.id) {
            await new Notification({ 
                recipient: post.userId, 
                sender: req.user.id, 
                type: 'comment', 
                message: 'commented on your post.', 
                relatedId: post._id 
            }).save();
            
            await sendPushNotification(post.userId, `${user.name} commented on your post.`, "comment", user, post._id, post.image);
        }
        res.json(post.comments);
    } catch (e) { res.status(500).json({ error: "Error adding comment" }); }
});

app.delete("/api/posts/comment/:postId/:commentId", verifyToken, async (req, res) => {
    try {
        const post = await Post.findById(req.params.postId);
        if(!post) return res.status(404).json({error: "Post not found"});
        const comment = post.comments.id(req.params.commentId);
        if(!comment) return res.status(404).json({error: "Comment not found"});
        if(comment.userId.toString() === req.user.id || post.userId.toString() === req.user.id) {
            comment.deleteOne(); 
            await post.save();
            return res.json(post.comments); 
        } else {
            return res.status(401).json({error: "Unauthorized"});
        }
    } catch(e) { console.error(e); res.status(500).json({error: "Server Error"}); }
});

app.get("/api/notifications", verifyToken, async (req, res) => {
    try { 
        const notifs = await Notification.find({ recipient: req.user.id })
            .populate("sender", "name photo username")
            .sort({ createdAt: -1 }); 
        res.json(notifs); 
    } catch(e) { res.status(500).json({error: "Error"}); }
});
app.delete('/api/notifications/:id', verifyToken, async (req, res) => {
    try { await Notification.findByIdAndDelete(req.params.id); res.json({ msg: "Deleted" }); } catch (err) { res.status(500).send('Server Error'); }
});

// --- CHAT & MESSAGES ---
app.get("/api/chat/conversations", verifyToken, async (req, res) => {
    const messages = await Message.find({ $or: [{ senderId: req.user.id }, { receiverId: req.user.id }] }).populate("senderId", "name photo").populate("receiverId", "name photo").sort({ timestamp: -1 });
    const usersMap = new Map(); 
    messages.forEach(msg => { 
        const other = msg.senderId._id.toString() === req.user.id ? msg.receiverId : msg.senderId; 
        if(!usersMap.has(other._id.toString())) usersMap.set(other._id.toString(), { _id: other._id, name: other.name, photo: other.photo, lastMsg: msg.content, time: msg.timestamp }); 
    });
    res.json(Array.from(usersMap.values()));
});
app.get("/api/messages/:otherId", verifyToken, async (req, res) => { const msgs = await Message.find({ $or: [{ senderId: req.user.id, receiverId: req.params.otherId }, { senderId: req.params.otherId, receiverId: req.user.id }] }).sort({ timestamp: 1 }); res.json(msgs); });

// ✅ SEND MESSAGE
app.post("/api/messages", verifyToken, async (req, res) => { 
    try {
        await new Message({ senderId: req.user.id, receiverId: req.body.receiverId, content: req.body.content }).save(); 
        
        // DB Notification (Badge)
        const existing = await Notification.findOne({ recipient: req.body.receiverId, sender: req.user.id, type: 'message', isRead: false });
        if(!existing) await new Notification({ recipient: req.body.receiverId, sender: req.user.id, type: 'message', message: `sent you a message.`, relatedId: req.user.id }).save();
        
        // 🔔 PUSH NOTIFICATION
        const sender = await User.findById(req.user.id);
        await sendPushNotification(req.body.receiverId, `${sender.name}: ${req.body.content}`, "message", sender, sender._id);

        res.json({ message: "Sent" });
    } catch(e) { res.status(500).json({error: "Error"}); }
});

// ✅ MESSAGE FILE UPLOAD
app.post("/api/messages/upload", verifyToken, upload.single("chatFile"), async (req, res) => { 
    if (!req.file) return res.status(400).json({ error: "No file" }); 
    const url = req.file.path; 
    const type = req.file.mimetype.startsWith("video") ? "video" : "image"; 
    await new Message({ senderId: req.user.id, receiverId: req.body.receiverId, content: "", type, fileUrl: url }).save(); 
    res.json({ message: "File Sent" }); 
});

app.delete("/api/messages/:id", verifyToken, async (req, res) => { await Message.findByIdAndDelete(req.params.id); res.json({ message: "Deleted" }); });
app.delete("/api/messages/clear/:otherId", verifyToken, async (req, res) => { await Message.deleteMany({ $or: [{ senderId: req.user.id, receiverId: req.params.otherId }, { senderId: req.params.otherId, receiverId: req.user.id }] }); res.json({ message: "Cleared" }); });

// --- JOBS PROXY ---
app.get("/api/jobs/mantiks", async (req, res) => { try { const r = await axios.get('https://jsearch.p.rapidapi.com/search', { params: { query: `${req.query.what} in India`, page: '1', num_pages: '1' }, headers: { 'X-RapidAPI-Key': process.env.RAPID_API_KEY, 'X-RapidAPI-Host': 'jsearch.p.rapidapi.com' } }); res.json({ source: "JSearch", data: r.data.data }); } catch (err) { res.json({ source: "System", data: [], error: "Search failed" }); } });
app.get("/api/jobs/google", async (req, res) => { try { const r = await axios.get(`https://serpapi.com/search.json?engine=google_jobs&q=${req.query.q}&location=${req.query.location}&api_key=${process.env.SERP_API_KEY}`); res.json({ source: "Google", data: r.data.jobs_results }); } catch (err) { res.status(500).json({ error: "Error" }); } });
app.get("/api/jobs/adzuna", async (req, res) => {
    try { const { what, where } = req.query; const url = `https://api.adzuna.com/v1/api/jobs/in/search/1?app_id=${process.env.ADZUNA_APP_ID}&app_key=${process.env.ADZUNA_APP_KEY}&results_per_page=20&what=${what}&where=${where}`; const response = await axios.get(url); res.json({ source: "Adzuna", data: response.data.results }); } catch (err) { res.status(500).json({ error: "Adzuna Error" }); }
});
app.get("/api/jobs/jsearch", async (req, res) => {
    try { const { query } = req.query; const options = { method: 'GET', url: 'https://jsearch.p.rapidapi.com/search', params: { query: query, page: '1', num_pages: '1' }, headers: { 'X-RapidAPI-Key': process.env.RAPID_API_KEY, 'X-RapidAPI-Host': 'jsearch.p.rapidapi.com' } }; const response = await axios.request(options); res.json({ source: "JSearch", data: response.data.data }); } catch (err) { res.status(500).json({ error: "JSearch Error" }); }
});
app.get("/api/jobs/mantiks/company", async (req, res) => {
    const { name } = req.query;
    try {
        const options = { method: 'GET', url: 'https://jsearch.p.rapidapi.com/search', params: { query: `${name} jobs in India`, page: '1', num_pages: '1' }, headers: { 'X-RapidAPI-Key': process.env.RAPID_API_KEY, 'X-RapidAPI-Host': 'jsearch.p.rapidapi.com' } };
        const response = await axios.request(options);
        const mappedData = response.data.data.map(job => ({ job_title: job.job_title, company_name: job.employer_name, job_location: job.job_city || job.job_country, job_apply_link: job.job_apply_link, job_description: job.job_description }));
        res.json({ source: "JSearch (Company Proxy)", data: mappedData });
    } catch (err) { res.json({ source: "System", data: [], error: "No data found" }); }
});
// ======================================================
// 🧹 CLEANUP ROUTE: Old Deleted Users ka Data Saaf Karein
// ======================================================
app.get("/api/admin/cleanup-database", async (req, res) => {
    try {
        console.log("🧹 Cleanup Started...");

        // 1. abhi jitne users zinda hain (Active Users) unki list nikalo
        const allUsers = await User.find({}, "_id");
        const validUserIds = allUsers.map(user => user._id);

        console.log(`ℹ️ Valid Users Found: ${validUserIds.length}`);

        // 2. Aise Posts delete karo jinke Malik (User) ab exist nahi karte
        const deletedPosts = await Post.deleteMany({ userId: { $nin: validUserIds } });
        console.log(`🗑️ Orphan Posts Deleted: ${deletedPosts.deletedCount}`);

        // 3. Likes saaf karo (Jo user exist nahi karte unke like hatao)
        const updatedLikes = await Post.updateMany(
            {},
            { $pull: { likes: { $nin: validUserIds } } }
        );
        console.log(`❤️ Invalid Likes Removed`);

        // 4. Comments saaf karo
        const updatedComments = await Post.updateMany(
            {},
            { $pull: { comments: { userId: { $nin: validUserIds } } } }
        );
        console.log(`💬 Invalid Comments Removed`);

        // 5. Followers/Following/Blocked Lists saaf karo
        const updatedUsers = await User.updateMany(
            {},
            { 
                $pull: { 
                    followers: { $nin: validUserIds }, 
                    following: { $nin: validUserIds },
                    blockedUsers: { $nin: validUserIds }
                } 
            }
        );
        console.log(`👥 Invalid Followers/Following Removed`);

        // 6. Messages delete karo (Jaha Sender ya Receiver gayab ho)
        const deletedMessages = await Message.deleteMany({
            $or: [
                { senderId: { $nin: validUserIds } },
                { receiverId: { $nin: validUserIds } }
            ]
        });
        console.log(`✉️ Orphan Messages Deleted: ${deletedMessages.deletedCount}`);

        // 7. Notifications delete karo
        const deletedNotifs = await Notification.deleteMany({
            $or: [
                { recipient: { $nin: validUserIds } },
                { sender: { $nin: validUserIds } }
            ]
        });
        console.log(`🔔 Orphan Notifications Deleted: ${deletedNotifs.deletedCount}`);

        res.json({
            message: "✅ Database Cleanup Complete!",
            details: {
                deletedPosts: deletedPosts.deletedCount,
                deletedMessages: deletedMessages.deletedCount,
                deletedNotifications: deletedNotifs.deletedCount,
                info: "Likes, Comments, and Follows from deleted users have been removed."
            }
        });

    } catch (e) {
        console.error(e);
        res.status(500).json({ error: "Cleanup Failed", details: e.message });
    }
});
const postSchema = new mongoose.Schema({
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    content: { type: String, required: true },
    image: { type: String }, 
    video: { type: String }, // Naya field video ke liye
    likes: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }], 
    // ... baki sab same rahega
}, { timestamps: true });
app.listen(PORT, () => console.log(`🚀 Zobbly Server Running on Port ${PORT}`));
