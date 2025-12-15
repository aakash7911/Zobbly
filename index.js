// --- FIREBASE ADMIN SETUP (Added for Push Notifications) ---
const admin = require("firebase-admin");

// ⚠️ IMPORTANT: Is file ko apne folder me rakhein (Firebase Console -> Project Settings -> Service Accounts -> Generate Key)
try {
    const serviceAccount = require("./zobbly-firebase-adminsdk.json");
    admin.initializeApp({
        credential: admin.credential.cert(serviceAccount)
    });
    console.log("✅ Firebase Admin Initialized");
} catch (error) {
    console.log("⚠️ Firebase Key missing! Notification nahi jayega. (zobbly-firebase-adminsdk.json check karein)");
}

// --- SMART PUSH NOTIFICATION HELPER (Updated) ---
// ✅ CREATE POST (Updated for Followers Notification with Image)
// --- SMART PUSH NOTIFICATION HELPER (Updated) ---
const sendPushNotification = async (receiverId, bodyText, type, senderData, relatedId, postImage = null) => {
  try {
    const receiver = await User.findById(receiverId);
    
    // 🔥 Tumhara Custom Logo URL
    const DEFAULT_ICON = "https://i.ibb.co/PG8q0bgp/Screenshot-2025-12-10-at-8-01-33-AM.png";

    const senderName = senderData.name || "Zobbly User";
    let notificationImage = DEFAULT_ICON;  // Default image

    // LOGIC: Image kya dikhani hai?
    if ((type === 'like' || type === 'comment') && postImage) {
        notificationImage = postImage; // Post ki photo
    } else if (type === 'message' || type === 'follow') {
        notificationImage = senderData.photo || DEFAULT_ICON; // User ki photo ya Logo
    }

    let title = "New Notification";
    if (type === 'follow') title = "New Follower";
    if (type === 'like') title = "New Like";
    if (type === 'comment') title = "New Comment";
    if (type === 'message') title = `Message from ${senderName}`;

    if (receiver && receiver.fcmToken) {
      await admin.messaging().send({
        token: receiver.fcmToken,
        notification: {
          title: title,
          body: bodyText,
          image: notificationImage, // Android notification tray image
        },
        data: {
          type: type,
          relatedId: relatedId ? relatedId.toString() : "", // 🔥 Ye ID click par sahi jagah le jayegi
          senderName: senderName,
          senderPhoto: senderData.photo || "",
          click_action: "FLUTTER_NOTIFICATION_CLICK"
        },
        android: {
            notification: {
                imageUrl: notificationImage,
                icon: 'stock_ticker_update', // Default small icon resource name (Android side)
                color: '#7f5af0' // Purple color matching your theme
            }
        }
      });
      console.log(`✅ Notification Sent to ${receiver.name} | Type: ${type}`);
    }
  } catch (error) {
    console.log("❌ Notification Error:", error.message);
  }
};
// --- SMART PUSH NOTIFICATION HELPER (Single User) ---
/*const sendPushNotification = async (receiverId, bodyText, type, senderData) => {
  try {
    const receiver = await User.findById(receiverId);
    
    const senderName = senderData.name || "Zobbly User";
    const senderPhoto = senderData.photo || ""; 

    let title = "New Notification";
    if (type === 'follow') title = "New Follower";
    if (type === 'like') title = "New Like";
    if (type === 'comment') title = "New Comment";
    if (type === 'message') title = `Message from ${senderName}`;

    if (receiver && receiver.fcmToken) {
      await admin.messaging().send({
        token: receiver.fcmToken,
        notification: {
          title: title,
          body: bodyText,
          image: senderPhoto, 
        },
        data: {
          type: type,
          senderName: senderName,
          senderPhoto: senderPhoto,
          time: new Date().toISOString(),
          click_action: "FLUTTER_NOTIFICATION_CLICK"
        }
      });
      console.log(`✅ Smart Notification Sent to ${receiver.name}`);
    }
  } catch (error) {
    console.log("❌ Notification Error:", error.message);
  }
};*/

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

const app = express();
const PORT = process.env.PORT || 5000;

// Base Route
app.get('/', (req, res) => {
  res.send("Hello! Server is Running (Zobbly Advanced v2)");
});

// 📁 Create Uploads Folder
if (!fs.existsSync("./uploads")) {
    fs.mkdirSync("./uploads");
}

// ------------------- MIDDLEWARE -------------------
app.use(express.json());
app.use(cors({
    origin: "*",
    methods: ["GET", "POST", "PUT", "DELETE"],
    allowedHeaders: ["Content-Type", "x-auth-token"]
}));
app.use("/uploads", express.static("uploads"));

// ------------------- DATABASE CONNECT -------------------
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log("✅ MongoDB Connected Successfully"))
  .catch((err) => console.log("❌ MongoDB Connection Error:", err));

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
  following: [{ type: mongoose.Schema.Types.ObjectId, ref: "User" }]
}, { timestamps: true });

const User = mongoose.model("User", userSchema);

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

// 4. Message Schema
const messageSchema = new mongoose.Schema({
    senderId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    receiverId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    content: { type: String }, 
    type: { type: String, default: "text" }, 
    fileUrl: { type: String }, 
    timestamp: { type: Date, default: Date.now }
});
const Message = mongoose.model("Message", messageSchema);

// ------------------- MULTER -------------------
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, "uploads/"),
  filename: (req, file, cb) => cb(null, Date.now() + path.extname(file.originalname))
});
const upload = multer({ storage });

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

app.post("/api/register", async (req, res) => {
  try { 
      const { name, email, password, username, country, language } = req.body; 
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
      res.json({ message: "Registered" }); 
  } catch (err) { res.status(500).json({ error: "Server Error" }); }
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

// OTP Routes
app.post("/api/send-otp", async (req, res) => {
  try { 
      const { email, type } = req.body; 
      const user = await User.findOne({ email });
      if (!user) return res.status(404).json({ error: "User not found" }); 

      const otpCode = Math.floor(100000 + Math.random() * 900000).toString(); 
      user.otp = otpCode; 
      user.otpExpires = Date.now() + 10 * 60 * 1000; 
      await user.save(); 

      const logoUrl = "https://i.ibb.co/wZs0mpp2/screenshot-2025-11-25-at-10-24-21-pm-removebg-preview.png";
      let subject = "Verification Code";
      let heading = "Verification Code";
      let messageText = "Please use the code below to verify your identity.";

      if (type === 'register') {
          subject = "Welcome to Zobbly! Verify your account";
          heading = "Verify Your Account";
          messageText = "Welcome to Zobbly! Use the OTP below to complete your registration.";
      } else if (type === 'forgot') {
          subject = "Reset Password Request - Zobbly";
          heading = "Reset Your Password";
          messageText = "We received a request to reset your password. Use the code below to proceed.";
      }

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
        sender: { name: "Zobbly App", email: process.env.SENDER_EMAIL },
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

app.post("/api/verify-otp", async (req, res) => {
  try { 
      const { email, otp } = req.body; 
      const user = await User.findOne({ email }); 
      if (!user || String(user.otp) !== String(otp)) return res.status(400).json({ error: "Invalid" }); 
      res.json({ message: "Verified" }); 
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
        res.json({ user, posts });
    } catch (e) { res.status(500).json({ error: "Error" }); }
});


// ✅ FOLLOW/UNFOLLOW (Fixed Logic)
app.put("/api/user/follow/:id", verifyToken, async (req, res) => {
    try {
        const targetId = req.params.id; 
        const myId = req.user.id;        
        
        if(targetId === myId) return res.status(400).json({error: "Cannot follow yourself"});
        
        const targetUser = await User.findById(targetId);
        const me = await User.findById(myId);

        if (!targetUser || !me) return res.status(404).json({error: "User not found"});

        // 🔥 FIX: ID ko String me convert karke check karein
        const isFollowing = targetUser.followers.some(id => id.toString() === myId);

        let status = "";

        if(isFollowing) {
            // Unfollow Logic
            targetUser.followers = targetUser.followers.filter(id => id.toString() !== myId);
            me.following = me.following.filter(id => id.toString() !== targetId);
            status = "unfollowed";
        } else {
            // Follow Logic
            targetUser.followers.push(myId);
            me.following.push(targetId);
            status = "followed";

            // Database Notification
            await new Notification({ 
                recipient: targetId, 
                sender: myId, 
                type: 'follow', 
                message: `${me.name} started following you.`, 
                relatedId: myId 
            }).save();
            
            // Push Notification
            // Note: Hum me._id bhej rahe hain taaki click karne par profile khule
            await sendPushNotification(targetId, `${me.name} started following you.`, "follow", me, me._id);
        }

        await targetUser.save(); 
        await me.save();
        
        res.json({ status: status, followersCount: targetUser.followers.length });
    } catch(e) { 
        console.error(e);
        res.status(500).json({error: "Error"}); 
    }
});
// Follow
/*app.put("/api/user/follow/:id", verifyToken, async (req, res) => {
    try {
        const targetId = req.params.id; const myId = req.user.id;       
        if(targetId === myId) return res.status(400).json({error: "Cannot follow yourself"});
        const targetUser = await User.findById(targetId);
        const me = await User.findById(myId);
        let status = "";
        if(targetUser.followers.includes(myId)) {
            targetUser.followers.pull(myId); me.following.pull(targetId); status = "unfollowed";
        } else {
            targetUser.followers.push(myId); me.following.push(targetId); status = "followed";
            await new Notification({ recipient: targetId, sender: myId, type: 'follow', message: `${me.name} started following you.`, relatedId: myId }).save();
            /await sendPushNotification(targetId, `${me.name} started following you.`, "follow", me);
   
}
        }
        await targetUser.save(); await me.save();
        res.json({ status: status, followersCount: targetUser.followers.length });
    } catch(e) { res.status(500).json({error: "Error"}); }
});*/

// User Actions
app.put("/api/user/update", verifyToken, async (req, res) => { try { await User.findByIdAndUpdate(req.user.id, { name: req.body.name, headline: req.body.headline }); res.json({ message: "Updated" }); } catch(e) { res.status(500).json({error:"Error"}); } });
app.delete("/api/user/delete", verifyToken, async (req, res) => { try { await User.findByIdAndDelete(req.user.id); await Post.deleteMany({ userId: req.user.id }); await Message.deleteMany({ $or: [{ senderId: req.user.id }, { receiverId: req.user.id }] }); res.json({ message: "Deleted" }); } catch(e) { res.status(500).json({error:"Error"}); } });
app.get("/api/user/backup", verifyToken, async (req, res) => { try { const user = await User.findById(req.user.id); const posts = await Post.find({ userId: req.user.id }); const messages = await Message.find({ $or: [{ senderId: req.user.id }, { receiverId: req.user.id }] }); res.json({ user, posts, messages }); } catch(e) { res.status(500).json({error:"Error"}); } });
app.post("/api/user/add-experience", verifyToken, async (req, res) => { await User.findByIdAndUpdate(req.body.userId, { $push: { experience: req.body.experienceData } }); res.json({ message: "Added" }); });
app.put("/api/user/experience/:expId", verifyToken, async (req, res) => { const user = await User.findById(req.user.id); const exp = user.experience.id(req.params.expId); if(exp){ exp.company = req.body.company; exp.role = req.body.role; exp.year = req.body.year; await user.save(); res.json({ message: "Updated" }); } });
app.delete("/api/user/experience/:expId", verifyToken, async (req, res) => { const user = await User.findById(req.user.id); user.experience.pull(req.params.expId); await user.save(); res.json({ message: "Deleted" }); });
app.post("/api/user/upload-photo", verifyToken, upload.single("photo"), async (req, res) => { if (!req.file) return res.status(400).json({ error: "No file" }); const url = `https://zobbly.onrender.com/uploads/${req.file.filename}`; await User.findByIdAndUpdate(req.user.id, { photo: url }); res.json({ photoUrl: url }); });
app.get("/api/search", verifyToken, async (req, res) => { const users = await User.find({ $or: [ { name: { $regex: req.query.q, $options: "i" } }, { username: { $regex: req.query.q, $options: "i" } } ], _id: { $ne: req.user.id } }).select("name photo email username"); res.json(users); });

app.put("/api/user/block/:id", verifyToken, async (req, res) => { 
    try { 
        const user = await User.findById(req.user.id); 
        const targetId = new mongoose.Types.ObjectId(req.params.id); 
        if (user.blockedUsers.includes(targetId)) { 
            user.blockedUsers.pull(targetId); 
            res.json({ message: "Unblocked", status: "unblocked" }); 
        } else { 
            user.blockedUsers.push(targetId); 
            res.json({ message: "Blocked", status: "blocked" }); 
        } 
        await user.save(); 
    } catch(e) { res.status(500).json({error:"Error"}); } 
});

app.post('/api/user/report/:id', verifyToken, async (req, res) => {
    try {
        const targetUser = await User.findById(req.params.id);
        if (!targetUser) return res.status(404).json({ error: "User not found" });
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
        post.reportedBy.push(req.user.id);
        await post.save();
        const postOwner = await User.findById(post.userId);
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

// ✅ CREATE POST (UPDATED FOR GLOBAL PUSH IF zobbly.com)
app.post("/api/posts/create", verifyToken, upload.single("postImage"), async (req, res) => {
    try {
        const img = req.file ? `https://zobbly.onrender.com/uploads/${req.file.filename}` : "";
        const newPost = new Post({ userId: req.user.id, content: req.body.content, image: img }); 
        await newPost.save();
        
        const user = await User.findById(req.user.id);
        
        // --- 🔴 DATABASE NOTIFICATION ---
        if(user.followers.length > 0) {
            const notifications = user.followers.map(followerId => ({
                recipient: followerId, sender: req.user.id, type: 'post',
                message: `added a new post.`, relatedId: newPost._id
            }));
            await Notification.insertMany(notifications);
        }

        // --- 🔴 SMART PUSH NOTIFICATION LOGIC ---
        try {
            let tokens = [];

            // Case 1: Agar User "zobbly.com" hai -> Send to EVERYONE
            if (user.username === "zobbly.com") {
                console.log("📢 zobbly.com posted! Preparing Global Broadcast...");
                // Fetch All users except sender who have Token
                const allUsers = await User.find({ 
                    _id: { $ne: req.user.id }, 
                    fcmToken: { $exists: true, $ne: "" } 
                });
                tokens = allUsers.map(u => u.fcmToken);
            } 
            // Case 2: Normal User -> Send to FOLLOWERS only
            else {
                const followers = await User.find({ 
                    _id: { $in: user.followers }, 
                    fcmToken: { $exists: true, $ne: "" } 
                });
                tokens = followers.map(u => u.fcmToken);
            }

            // Send Notifications (Bulk)
            if (tokens.length > 0) {
                const message = {
                    notification: {
                        title: `New Post from ${user.name}`,
                        body: req.body.content || "Check out this new post!",
                        image: img || ""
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
        // ------------------------------------------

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

app.put("/api/posts/like/:id", verifyToken, async (req, res) => {
    try {
        const post = await Post.findById(req.params.id);
        const me = await User.findById(req.user.id);
        if(post.likes.includes(req.user.id)) { post.likes.pull(req.user.id); } 
        else { 
            post.likes.push(req.user.id);
            if(post.userId.toString() !== req.user.id) {
                await new Notification({ recipient: post.userId, sender: req.user.id, type: 'like', message: 'liked your post.', relatedId: post._id }).save();
                /*await sendPushNotification(post.userId, `${me.name} liked your post.`, "like", me);*/
                await sendPushNotification(post.userId, `${me.name} liked your post.`, "like", me, post._id, post.image);
      
            }
        }
        await post.save(); res.json(post.likes);
    } catch (e) { res.status(500).json({error: "Error"}); }
});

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
            /*await sendPushNotification(post.userId, `${user.name} commented on your post.`, "comment", user);*/
            await sendPushNotification(post.userId, `${user.name} commented: ${req.body.text}`, "comment", user, post._id, post.image);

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

// ✅ SEND MESSAGE (Updated for Notification)
app.post("/api/messages", verifyToken, async (req, res) => { 
    try {
        await new Message({ senderId: req.user.id, receiverId: req.body.receiverId, content: req.body.content }).save(); 
        
        // DB Notification (To show badge)
        const existing = await Notification.findOne({ recipient: req.body.receiverId, sender: req.user.id, type: 'message', isRead: false });
        if(!existing) await new Notification({ recipient: req.body.receiverId, sender: req.user.id, type: 'message', message: `sent you a message.`, relatedId: req.user.id }).save();
        
        // 🔥 PUSH NOTIFICATION TO RECEIVER
        const sender = await User.findById(req.user.id);
        await sendPushNotification(req.body.receiverId, `${sender.name}: ${req.body.content}`, "message", sender);

        res.json({ message: "Sent" });
    } catch(e) { res.status(500).json({error: "Error"}); }
});

app.post("/api/messages/upload", verifyToken, upload.single("chatFile"), async (req, res) => { if (!req.file) return res.status(400).json({ error: "No file" }); const url = `https://zobbly.onrender.com/uploads/${req.file.filename}`; const type = req.file.mimetype.startsWith("video") ? "video" : "image"; await new Message({ senderId: req.user.id, receiverId: req.body.receiverId, content: "", type, fileUrl: url }).save(); res.json({ message: "File Sent" }); });
app.delete("/api/messages/:id", verifyToken, async (req, res) => { await Message.findByIdAndDelete(req.params.id); res.json({ message: "Deleted" }); });
app.delete("/api/messages/clear/:otherId", verifyToken, async (req, res) => { await Message.deleteMany({ $or: [{ senderId: req.user.id, receiverId: req.params.otherId }, { senderId: req.params.otherId, receiverId: req.user.id }] }); res.json({ message: "Cleared" }); });

// --- JOBS PROXY ---
app.get("/api/jobs/mantiks", async (req, res) => { try { const r = await axios.get('https://jsearch.p.rapidapi.com/search', { params: { query: `${req.query.what} in India`, page: '1', num_pages: '1' }, headers: { 'X-RapidAPI-Key': process.env.RAPID_API_KEY, 'X-RapidAPI-Host': 'jsearch.p.rapidapi.com' } }); res.json({ source: "JSearch", data: r.data.data }); } catch (err) { res.json({ source: "System", data: [], error: "Search failed" }); } });
app.get("/api/jobs/google", async (req, res) => { try { const r = await axios.get(`https://serpapi.com/search.json?engine=google_jobs&q=${req.query.q}&location=${req.query.location}&api_key=${process.env.SERP_API_KEY}`); res.json({ source: "Google", data: r.data.jobs_results }); } catch (err) { res.status(500).json({ error: "Error" }); } });

app.listen(PORT, () => console.log(`🚀 Zobbly Server Running on Port ${PORT}`));
