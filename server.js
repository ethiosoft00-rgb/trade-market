// ============================================================
// TRADE MARKET BACKEND (PRACTICE-COIN VERSION)
// COMPLETE server.js (fixed)
//
// FIXES IN THIS VERSION
//  1. Admin account is created / repaired automatically at startup
//     from ADMIN_PHONE + ADMIN_PASSWORD_HASH (or ADMIN_PASSWORD),
//     so the admin can always log in through the main login form.
//  2. Frontend fallback route works on Express 4 AND Express 5
//     (the old "/{*splat}" path crashes / never matches on Express 4).
//  3. req.body is always an object (Express 5 leaves it undefined
//     when a request has no body).
//  4. Works with BOTH `password_hash` and the old `password` column.
//  5. Reward approval is rolled back if crediting the wallet fails.
//  6. Rate-limit maps are cleaned up (no slow memory growth).
//  7. Optional TRUST_PROXY setting for hosts such as Render/Railway.
//  8. Removed the unused "coin_rate" setting.
//
// All balances are virtual practice coins. No real-money
// deposits, withdrawals or bank/Telebirr accounts exist.
// ============================================================

import "dotenv/config";
import express from "express";
import cors from "cors";
import path from "path";
import crypto from "crypto";
import net from "net";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { fileURLToPath } from "url";
import { createClient } from "@supabase/supabase-js";

// Helps on unstable connections to Cloudflare-hosted services.
if (typeof net.setDefaultAutoSelectFamilyAttemptTimeout === "function") {
    net.setDefaultAutoSelectFamilyAttemptTimeout(2000);
}

// ------------------------------------------------------------
// CONFIGURATION
// ------------------------------------------------------------

const app = express();
const PORT = Number(process.env.PORT || 5000);

const MIN_PACKAGE_AMOUNT = 1;                 // practice coins
const DEFAULT_STARTING_COINS = 1000;          // admin can change in settings
const DEFAULT_REFERRAL_RATES = { A: 15, B: 2, C: 1 }; // percent, admin-adjustable

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, "public");

const SUPABASE_URL = (process.env.SUPABASE_URL || "").trim();
const SUPABASE_SERVICE_KEY = (
    process.env.SUPABASE_SERVICE_KEY ||
    process.env.SUPABASE_SERVICE_ROLE_KEY || ""
).trim();
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_USERNAME = process.env.ADMIN_USERNAME;
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH;

if (!SUPABASE_URL || !SUPABASE_SERVICE_KEY) {
    console.error("Missing SUPABASE_URL or SUPABASE_SERVICE_KEY (or SUPABASE_SERVICE_ROLE_KEY) in .env");
    process.exit(1);
}
if (!JWT_SECRET || JWT_SECRET.length < 32) {
    console.error("JWT_SECRET must contain at least 32 characters.");
    process.exit(1);
}

const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_KEY, {
    auth: { autoRefreshToken: false, persistSession: false }
});

// ------------------------------------------------------------
// MIDDLEWARE
// ------------------------------------------------------------

app.disable("x-powered-by");
if (process.env.TRUST_PROXY) {
    // Set TRUST_PROXY=1 when the app runs behind a hosting proxy.
    app.set("trust proxy", Number(process.env.TRUST_PROXY) || 1);
}
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true, limit: "2mb" }));

// FIX: Express 5 leaves req.body undefined when there is no body.
app.use((req, res, next) => {
    if (!req.body || typeof req.body !== "object") req.body = {};
    next();
});

app.use(express.static(PUBLIC_DIR));

app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "SAMEORIGIN");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    next();
});

// Basic API request limiter (per IP).
const requestCounts = new Map();
app.use("/api", (req, res, next) => {
    const key = req.ip || "unknown";
    const now = Date.now();
    const windowMs = 60 * 1000;
    const maxRequests = 180;
    let record = requestCounts.get(key);
    if (!record || now - record.startedAt > windowMs) {
        record = { startedAt: now, count: 0 };
    }
    record.count += 1;
    requestCounts.set(key, record);
    if (record.count > maxRequests) {
        return res.status(429).json({
            success: false,
            message: "Too many requests. Please try again shortly."
        });
    }
    next();
});

// Stricter limiter for login attempts.
const loginAttempts = new Map();
function loginLimiter(req, res, next) {
    const key = (req.ip || "unknown") + ":" + normalizePhone(req.body?.phone || req.body?.username || "");
    const now = Date.now();
    const rec = loginAttempts.get(key);
    if (rec && now - rec.startedAt < 15 * 60 * 1000 && rec.count >= 10) {
        return failure(res, "Too many login attempts. Try again in 15 minutes.", 429);
    }
    res.on("finish", () => {
        if (res.statusCode === 401) {
            const r = loginAttempts.get(key);
            if (!r || now - r.startedAt >= 15 * 60 * 1000) {
                loginAttempts.set(key, { startedAt: now, count: 1 });
            } else {
                r.count += 1;
            }
        } else if (res.statusCode < 400) {
            loginAttempts.delete(key);
        }
    });
    next();
}

// FIX: clean old limiter records so the maps do not grow forever.
setInterval(() => {
    const now = Date.now();
    for (const [k, v] of requestCounts) if (now - v.startedAt > 60 * 1000) requestCounts.delete(k);
    for (const [k, v] of loginAttempts) if (now - v.startedAt > 15 * 60 * 1000) loginAttempts.delete(k);
}, 5 * 60 * 1000).unref();

// ------------------------------------------------------------
// GENERAL HELPERS
// ------------------------------------------------------------

class AppError extends Error {
    constructor(message, status = 400) {
        super(message);
        this.status = status;
    }
}

function success(res, data = {}, message = "Success", status = 200) {
    return res.status(status).json({ success: true, message, ...data });
}

function failure(res, message = "Request failed", status = 400) {
    return res.status(status).json({ success: false, message });
}

function cleanText(value, maxLength = 200) {
    if (value === undefined || value === null) return "";
    return String(value).trim().slice(0, maxLength);
}

function normalizePhone(value) {
    return cleanText(value, 30).replace(/[\s()-]/g, "");
}

function validPhone(phone) {
    return /^\+?[0-9]{9,15}$/.test(phone);
}

function validAmount(value) {
    const amount = Number(value);
    return Number.isFinite(amount) && amount > 0;
}

function money(value) {
    return Math.round((Number(value) + Number.EPSILON) * 100) / 100;
}

function nowIso() {
    return new Date().toISOString();
}

function makeReferralCode() {
    return crypto.randomBytes(5).toString("hex").toUpperCase();
}

function getBearerToken(req) {
    const header = req.headers.authorization || "";
    if (!header.startsWith("Bearer ")) return null;
    return header.slice(7).trim();
}

function createUserToken(user) {
    return jwt.sign(
        { sub: user.id, role: "user", phone: user.phone },
        JWT_SECRET,
        { expiresIn: "7d" }
    );
}

// Admin token. `sub` is set when the admin is a database user,
// so the same login form can open the admin panel directly.
function createAdminToken(user = null) {
    return jwt.sign(
        { role: "admin", sub: user?.id || null, phone: user?.phone || null },
        JWT_SECRET,
        { expiresIn: "8h" }
    );
}

function safeUser(user) {
    return {
        id: user.id,
        name: user.name || "",
        phone: user.phone,
        role: user.role || "user",
        status: user.status || "active",
        referral_code: user.referral_code || "",
        created_at: user.created_at
    };
}

// ------------------------------------------------------------
// PASSWORD HELPERS
// Work with the new `password_hash` column AND an older
// `password` column. A plain-text password typed by hand into
// Supabase is accepted once and upgraded to a bcrypt hash.
// ------------------------------------------------------------

function storedPassword(user) {
    return user?.password_hash || user?.password || "";
}

async function checkPassword(user, plain) {
    const stored = storedPassword(user);
    if (!stored) return false;

    if (/^\$2[aby]\$/.test(stored)) {
        return bcrypt.compare(plain, stored);
    }

    // Plain-text value saved by hand: compare safely, then upgrade it.
    const a = Buffer.from(stored);
    const b = Buffer.from(String(plain));
    const same = a.length === b.length && crypto.timingSafeEqual(a, b);
    if (same) {
        const hash = await bcrypt.hash(plain, 12);
        await supabase.from("users")
            .update({ password_hash: hash, password: hash, updated_at: nowIso() })
            .eq("id", user.id);
    }
    return same;
}

function isBlockedStatus(status) {
    return ["banned", "suspended", "disabled"].includes(String(status || "").toLowerCase());
}

function handleDatabaseError(res, error, fallback = "Database operation failed") {
    console.error("Supabase error:", error);
    if (error instanceof AppError) return failure(res, error.message, error.status);
    if (error?.code === "23505") return failure(res, "This record already exists.", 409);
    if (error?.code === "23503") return failure(res, "Related record was not found.", 400);
    return failure(res, error?.message || fallback, 500);
}

// Use inside catch blocks: AppError keeps its own status/message.
function sendError(res, error, fallback = "Something went wrong.") {
    if (error instanceof AppError) return failure(res, error.message, error.status);
    console.error(fallback, error);
    return failure(res, fallback, 500);
}

async function logAudit(action, details = {}) {
    try {
        await supabase.from("admin_logs").insert({ action, details, created_at: nowIso() });
    } catch (error) {
        console.error("Audit log error:", error.message);
    }
}

async function notifyUser(userId, title, message) {
    try {
        await supabase.from("user_notifications").insert({
            user_id: userId, title, message, is_read: false, created_at: nowIso()
        });
    } catch (error) {
        console.error("User notification error:", error.message);
    }
}

async function notifyAdmins(title, message, relatedId = null) {
    try {
        await supabase.from("admin_notifications").insert({
            title, message, related_id: relatedId, is_read: false, created_at: nowIso()
        });
    } catch (error) {
        console.error("Admin notification error:", error.message);
    }
}

// ------------------------------------------------------------
// PLATFORM SETTINGS (editable by admins)
// ------------------------------------------------------------

async function getSetting(key, fallback = null) {
    const { data, error } = await supabase
        .from("platform_settings").select("value").eq("key", key).maybeSingle();
    if (error) throw error;
    return data && data.value !== null && data.value !== undefined ? data.value : fallback;
}

async function getReferralRates() {
    const stored = await getSetting("referral_rates", null);
    const rates = { ...DEFAULT_REFERRAL_RATES, ...(stored && typeof stored === "object" ? stored : {}) };
    return { A: Number(rates.A), B: Number(rates.B), C: Number(rates.C) };
}

// ------------------------------------------------------------
// ADMIN ACCOUNT BOOTSTRAP
// Makes sure the administrator from .env exists in the users
// table with role "admin". Without this, the main login form
// says "Incorrect phone number or password" for the admin.
// ------------------------------------------------------------

async function ensureAdminAccount() {
    const phone = normalizePhone(process.env.ADMIN_PHONE || ADMIN_USERNAME || "");
    if (!validPhone(phone)) {
        console.warn("Admin bootstrap skipped: set ADMIN_PHONE in .env (9-15 digits).");
        return;
    }

    const plain = String(process.env.ADMIN_PASSWORD || "");
    let hash = (ADMIN_PASSWORD_HASH || "").trim();
    if (!hash && plain.length >= 8) hash = await bcrypt.hash(plain, 12);
    if (!hash) {
        console.warn("Admin bootstrap skipped: set ADMIN_PASSWORD_HASH (or ADMIN_PASSWORD, 8+ characters) in .env.");
        return;
    }

    const { data: existing, error } = await supabase.from("users")
        .select("id, role, status, password_hash, password").eq("phone", phone).maybeSingle();
    if (error) throw error;

    if (existing) {
        const patch = {};
        if (existing.role !== "admin") patch.role = "admin";
        if (isBlockedStatus(existing.status)) patch.status = "active";
        if (!existing.password_hash && !existing.password) {
            patch.password_hash = hash;
            patch.password = hash;
        }
        if (Object.keys(patch).length) {
            patch.updated_at = nowIso();
            const { error: updateError } = await supabase.from("users").update(patch).eq("id", existing.id);
            if (updateError) throw updateError;
            console.log("Admin account repaired for", phone);
        } else {
            console.log("Admin account ready for", phone);
        }
        return;
    }

    let referralCode = makeReferralCode();
    for (let i = 0; i < 5; i++) {
        const { data: owner } = await supabase.from("users")
            .select("id").eq("referral_code", referralCode).maybeSingle();
        if (!owner) break;
        referralCode = makeReferralCode();
    }

    const { data: created, error: insertError } = await supabase.from("users").insert({
        name: cleanText(process.env.ADMIN_NAME, 100) || "Administrator",
        phone,
        password_hash: hash,
        password: hash,
        referral_code: referralCode,
        role: "admin",
        status: "active",
        created_at: nowIso()
    }).select("id").single();
    if (insertError) throw insertError;

    const { error: walletError } = await supabase.from("wallets")
        .insert({ user_id: created.id, balance: 0, created_at: nowIso() });
    if (walletError) console.error("Admin wallet creation failed:", walletError.message);
    console.log("Admin account created for", phone);
}

// ------------------------------------------------------------
// PRACTICE-COIN WALLET ENGINE
// Compare-and-swap update so two requests cannot overwrite each
// other. Every change is written to the transactions table.
// ------------------------------------------------------------

async function adjustWallet(userId, delta, type, description = "") {
    delta = money(delta);
    for (let attempt = 0; attempt < 5; attempt++) {
        const { data: wallet, error } = await supabase
            .from("wallets").select("balance").eq("user_id", userId).maybeSingle();
        if (error) throw error;
        if (!wallet) throw new AppError("Wallet not found.", 404);

        const current = money(wallet.balance || 0);
        const next = money(current + delta);
        if (next < 0) throw new AppError("Not enough practice coins.", 400);

        const { data: updated, error: updateError } = await supabase
            .from("wallets")
            .update({ balance: next, updated_at: nowIso() })
            .eq("user_id", userId)
            .eq("balance", wallet.balance)
            .select("balance")
            .maybeSingle();
        if (updateError) throw updateError;

        if (updated) {
            const { error: txError } = await supabase.from("transactions").insert({
                user_id: userId,
                type,
                amount: delta,
                status: "completed",
                description,
                created_at: nowIso()
            });
            if (txError) console.error("Transaction log error:", txError.message);
            return next;
        }
    }
    throw new AppError("Wallet is busy. Please try again.", 409);
}

// Automatic rewards (e.g. new_member_reward, upgrade_reward).
async function grantAutomaticReward(userId, type, note = "") {
    const { data: config, error: configError } = await supabase
        .from("reward_configs").select("*")
        .eq("type", type).eq("active", true).eq("auto_approve", true).maybeSingle();
    if (configError) throw configError;
    if (!config) return null;

    const amount = money(config.amount || 0);
    const { data: reward, error } = await supabase.from("user_rewards").insert({
        user_id: userId, type, amount, status: "approved", note, created_at: nowIso()
    }).select("*").single();
    if (error) throw error;

    if (amount > 0) {
        await adjustWallet(userId, amount, "reward", `${type.replaceAll("_", " ")} reward`);
    }
    await notifyUser(userId, "Reward credited",
        `Your ${type.replaceAll("_", " ")} reward of ${amount} coins was credited.`);
    await notifyAdmins("Automatic reward credited",
        `${type.replaceAll("_", " ")} reward of ${amount} coins credited to user ${userId}.`, userId);
    return reward;
}

// ------------------------------------------------------------
// AUTHENTICATION MIDDLEWARE
// ------------------------------------------------------------

async function requireUser(req, res, next) {
    try {
        const token = getBearerToken(req);
        if (!token) return failure(res, "Please log in to continue.", 401);

        const decoded = jwt.verify(token, JWT_SECRET);
        if (decoded.role !== "user" || !decoded.sub) {
            return failure(res, "Invalid user session.", 401);
        }

        const { data: user, error } = await supabase
            .from("users")
            .select("id, name, phone, referral_code, role, status, created_at")
            .eq("id", decoded.sub).maybeSingle();
        if (error) return handleDatabaseError(res, error);

        if (!user || user.role === "admin") {
            return failure(res, "User account was not found.", 401);
        }
        if (isBlockedStatus(user.status)) {
            return failure(res, "This account is currently unavailable.", 403);
        }
        req.user = user;
        next();
    } catch {
        return failure(res, "Your session has expired. Please log in again.", 401);
    }
}

function requireAdmin(req, res, next) {
    try {
        const token = getBearerToken(req);
        if (!token) return failure(res, "Admin authentication required.", 401);
        const decoded = jwt.verify(token, JWT_SECRET);
        if (decoded.role !== "admin") return failure(res, "Admin access denied.", 403);
        req.admin = decoded;
        next();
    } catch {
        return failure(res, "Invalid or expired admin session.", 401);
    }
}

// ------------------------------------------------------------
// HEALTH CHECK
// ------------------------------------------------------------

app.get("/api/health", async (req, res) => {
    try {
        const { error } = await supabase.from("users").select("id").limit(1);
        if (error) throw error;
        return success(res, {
            server: "Trade Market",
            database: "connected",
            mode: "PRACTICE COINS (no real money)",
            time: nowIso()
        }, "Trade Market server is running.");
    } catch (error) {
        console.error("Health check:", error.message);
        return res.status(503).json({
            success: false, server: "Trade Market",
            database: "disconnected", message: "Database connection failed."
        });
    }
});

// ------------------------------------------------------------
// PUBLIC SETTINGS (customer service + channel links)
// Admins edit these (PUT /api/admin/settings).
// ------------------------------------------------------------

app.get("/api/public-settings", async (req, res) => {
    try {
        const { data, error } = await supabase.from("platform_settings")
            .select("key, value")
            .in("key", ["support_telegram", "support_channel", "join_recommendation"]);
        if (error) return handleDatabaseError(res, error);
        const settings = Object.fromEntries((data || []).map(r => [r.key, r.value]));
        return success(res, {
            settings: {
                support_telegram: settings.support_telegram || "https://t.me/TE21HUSH",
                support_telegram_label: "@TE21HUSH",
                support_channel: settings.support_channel || "https://t.me/Lucky21_Wheel",
                join_recommendation:
                    settings.join_recommendation ||
                    "Welcome! Join our Telegram channel and message customer service @TE21HUSH for help getting started."
            }
        });
    } catch (error) {
        return sendError(res, error, "Could not load settings.");
    }
});

// ------------------------------------------------------------
// USER REGISTRATION  (POST /api/auth/register)
// ------------------------------------------------------------

app.post("/api/auth/register", async (req, res) => {
    try {
        const name = cleanText(req.body.name, 100);
        const phone = normalizePhone(req.body.phone);
        const password = String(req.body.password || "");
        const confirmPassword = String(req.body.confirmPassword || req.body.confirm_password || "");
        const referralInput = cleanText(req.body.referralCode || req.body.referral_code, 30).toUpperCase();

        if (!name) return failure(res, "Please enter your full name.");
        if (!validPhone(phone)) return failure(res, "Enter a valid phone number.");
        if (password.length < 8) return failure(res, "Password must contain at least 8 characters.");
        if (confirmPassword && password !== confirmPassword) return failure(res, "Passwords do not match.");

        const { data: existingUser, error: existingError } = await supabase
            .from("users").select("id").eq("phone", phone).maybeSingle();
        if (existingError) return handleDatabaseError(res, existingError);
        if (existingUser) return failure(res, "An account with this phone number already exists.", 409);

        let referredBy = null;
        if (referralInput) {
            const { data: referrer, error: referralError } = await supabase
                .from("users").select("id").eq("referral_code", referralInput).maybeSingle();
            if (referralError) return handleDatabaseError(res, referralError);
            if (!referrer) return failure(res, "The referral code is not valid.");
            referredBy = referrer.id;
        }

        const passwordHash = await bcrypt.hash(password, 12);

        let referralCode = makeReferralCode();
        for (let attempts = 0; attempts < 5; attempts++) {
            const { data: codeOwner, error: codeError } = await supabase
                .from("users").select("id").eq("referral_code", referralCode).maybeSingle();
            if (codeError) return handleDatabaseError(res, codeError);
            if (!codeOwner) break;
            referralCode = makeReferralCode();
        }

        const { data: user, error: insertError } = await supabase
            .from("users")
            .insert({
                name, phone,
                password_hash: passwordHash,
                password: passwordHash,          // old NOT NULL column
                referral_code: referralCode,
                referred_by: referredBy,
                role: "user",
                status: "active",
                created_at: nowIso()
            })
            .select("id, name, phone, role, status, referral_code, created_at")
            .single();
        if (insertError) return handleDatabaseError(res, insertError);

        // Wallet starts with the admin-configured practice coins.
        const startingCoins = money(Number(await getSetting("starting_coins", DEFAULT_STARTING_COINS)) || 0);
        const { error: walletError } = await supabase.from("wallets").insert({
            user_id: user.id, balance: 0, created_at: nowIso()
        });
        if (walletError) {
            console.error("Wallet creation failed:", walletError.message);
            return failure(res, "Account created, but wallet setup failed. Contact support.", 500);
        }
        if (startingCoins > 0) {
            try {
                await adjustWallet(user.id, startingCoins, "starting_coins", "Practice starting coins");
            } catch (e) {
                console.error("Starting coins failed:", e.message);
            }
        }

        try {
            await grantAutomaticReward(user.id, "new_member_reward", "Automatic new member reward");
        } catch (rewardError) {
            console.error("Automatic new member reward failed:", rewardError.message);
        }

        await notifyAdmins("New member registered", `${name} (${phone}) joined the platform.`, user.id);
        if (referredBy) {
            await notifyUser(referredBy, "New team member", `${name} joined your team with your referral code.`);
        }
        await logAudit("USER_REGISTERED", { user_id: user.id, referred_by: referredBy });

        return success(res, {
            token: createUserToken(user),
            user: safeUser(user)
        }, "Your account has been created.", 201);
    } catch (error) {
        return sendError(res, error, "Registration failed. Please try again.");
    }
});

// ------------------------------------------------------------
// UNIFIED LOGIN  (POST /api/auth/login)
// Admin accounts receive an ADMIN token and role "admin", so the
// frontend opens the Admin Panel. Normal users get the user app.
// ------------------------------------------------------------

app.post("/api/auth/login", loginLimiter, async (req, res) => {
    try {
        const phone = normalizePhone(req.body.phone);
        const password = String(req.body.password || "");
        if (!validPhone(phone) || !password) {
            return failure(res, "Enter your phone number and password.");
        }

        const { data: user, error } = await supabase
            .from("users").select("*").eq("phone", phone).maybeSingle();
        if (error) return handleDatabaseError(res, error);
        if (!user || !storedPassword(user)) {
            return failure(res, "Incorrect phone number or password.", 401);
        }

        const ok = await checkPassword(user, password);
        if (!ok) return failure(res, "Incorrect phone number or password.", 401);

        if (isBlockedStatus(user.status)) {
            return failure(res, "This account is currently unavailable.", 403);
        }

        if (user.role === "admin") {
            await logAudit("ADMIN_LOGIN", { user_id: user.id, via: "main_login" });
            return success(res, {
                token: createAdminToken(user),
                role: "admin",
                user: safeUser(user)
            }, "Administrator login successful.");
        }

        await logAudit("USER_LOGIN", { user_id: user.id });
        return success(res, {
            token: createUserToken(user),
            role: "user",
            user: safeUser(user)
        }, "Login successful.");
    } catch (error) {
        return sendError(res, error, "Login failed. Please try again.");
    }
});

app.get("/api/auth/me", requireUser, (req, res) => success(res, { user: safeUser(req.user) }));

// Optional environment-based admin login (kept from the old code).
app.post("/api/admin/login", loginLimiter, async (req, res) => {
    try {
        if (!ADMIN_USERNAME || !ADMIN_PASSWORD_HASH) {
            return failure(res, "Admin login is not configured.", 503);
        }
        const username = cleanText(req.body.username, 100);
        const password = String(req.body.password || "");
        if (!username || !password) return failure(res, "Enter admin username and password.");

        const passwordMatches = await bcrypt.compare(password, ADMIN_PASSWORD_HASH);
        if (username !== ADMIN_USERNAME || !passwordMatches) {
            return failure(res, "Invalid admin username or password.", 401);
        }
        await logAudit("ADMIN_LOGIN", { username });
        return success(res, {
            token: createAdminToken(),
            admin: { username, role: "admin" }
        }, "Admin login successful.");
    } catch (error) {
        return sendError(res, error, "Admin login failed.");
    }
});

app.get("/api/admin/me", requireAdmin, (req, res) =>
    success(res, { admin: { role: "admin", id: req.admin.sub || null } })
);

// ------------------------------------------------------------
// PROFILE
// ------------------------------------------------------------

app.get("/api/profile", requireUser, (req, res) => success(res, { user: safeUser(req.user) }));

app.put("/api/profile", requireUser, async (req, res) => {
    try {
        const name = cleanText(req.body.name, 100);
        if (!name) return failure(res, "Name cannot be empty.");
        const { data, error } = await supabase.from("users")
            .update({ name, updated_at: nowIso() })
            .eq("id", req.user.id)
            .select("id, name, phone, role, status, referral_code, created_at").single();
        if (error) return handleDatabaseError(res, error);
        return success(res, { user: safeUser(data) }, "Profile updated.");
    } catch (error) {
        return sendError(res, error, "Could not update profile.");
    }
});

// ------------------------------------------------------------
// WALLET (practice coins) + DASHBOARD + TRANSACTIONS
// ------------------------------------------------------------

app.get("/api/wallet", requireUser, async (req, res) => {
    try {
        const { data: wallet, error } = await supabase
            .from("wallets").select("*").eq("user_id", req.user.id).maybeSingle();
        if (error) return handleDatabaseError(res, error);
        const balance = Number(wallet?.balance || 0);
        return success(res, { balance, wallet: { ...(wallet || {}), balance } });
    } catch (error) {
        return sendError(res, error, "Could not load wallet.");
    }
});

app.get("/api/transactions", requireUser, async (req, res) => {
    try {
        const { data, error } = await supabase.from("transactions").select("*")
            .eq("user_id", req.user.id)
            .order("created_at", { ascending: false }).limit(100);
        if (error) return handleDatabaseError(res, error);
        return success(res, { transactions: data || [] });
    } catch (error) {
        return sendError(res, error, "Could not load transactions.");
    }
});

app.get("/api/dashboard", requireUser, async (req, res) => {
    try {
        const [wallet, packages, referrals, transactions] = await Promise.all([
            supabase.from("wallets").select("balance").eq("user_id", req.user.id).maybeSingle(),
            supabase.from("user_packages").select("id", { count: "exact", head: true })
                .eq("user_id", req.user.id).eq("status", "active"),
            supabase.from("users").select("id", { count: "exact", head: true })
                .eq("referred_by", req.user.id),
            supabase.from("transactions").select("*").eq("user_id", req.user.id)
                .order("created_at", { ascending: false }).limit(5)
        ]);
        for (const r of [wallet, packages, referrals, transactions]) {
            if (r.error) return handleDatabaseError(res, r.error);
        }
        return success(res, {
            balance: Number(wallet.data?.balance || 0),
            packages: packages.count || 0,
            orders: 0,
            referrals: referrals.count || 0,
            transactions: transactions.data || []
        });
    } catch (error) {
        return sendError(res, error, "Could not load dashboard.");
    }
});

app.get("/api/notifications", requireUser, async (req, res) => {
    const { data, error } = await supabase.from("user_notifications").select("*")
        .eq("user_id", req.user.id).order("created_at", { ascending: false }).limit(100);
    if (error) return handleDatabaseError(res, error);
    return success(res, { notifications: data || [] });
});

// ------------------------------------------------------------
// PACKAGES (practice coins; admins create and schedule them)
// ------------------------------------------------------------

function formatPackage(pkg) {
    const dailyRate = Number(pkg.daily_reward_rate || pkg.daily_return || 0);
    const days = Number(pkg.duration_days || 0);
    return {
        ...pkg,
        price: Number(pkg.price || 0),
        duration_days: days,
        daily_reward_rate: dailyRate,
        daily_return: dailyRate,
        total_projected_reward_rate: money(dailyRate * days),
        practice_only: true
    };
}

function packageIsAvailable(pkg, now = Date.now()) {
    return (!pkg.starts_at || new Date(pkg.starts_at).getTime() <= now) &&
           (!pkg.ends_at || new Date(pkg.ends_at).getTime() > now);
}

app.get("/api/packages", requireUser, async (req, res) => {
    try {
        const { data, error } = await supabase.from("packages").select("*")
            .eq("active", true).order("duration_days", { ascending: true });
        if (error) return handleDatabaseError(res, error);
        return success(res, {
            packages: (data || []).filter(p => packageIsAvailable(p)).map(formatPackage),
            notice: "Packages use virtual practice coins only. Nothing here can be bought with or exchanged for real money."
        });
    } catch (error) {
        return sendError(res, error, "Could not load packages.");
    }
});

app.get("/api/packages/my", requireUser, async (req, res) => {
    try {
        const { data, error } = await supabase.from("user_packages")
            .select("*, packages(*)").eq("user_id", req.user.id)
            .order("created_at", { ascending: false });
        if (error) return handleDatabaseError(res, error);
        return success(res, { packages: data || [] });
    } catch (error) {
        return sendError(res, error, "Could not load your packages.");
    }
});

// Pays A/B/C upline commissions (practice coins) on the buyer's
// FIRST package purchase. Rates come from platform settings.
async function payFirstPurchaseCommissions(buyer, baseAmount) {
    const rates = await getReferralRates();
    const levelRates = [rates.A, rates.B, rates.C];
    let currentId = buyer.id;

    for (let level = 1; level <= 3; level++) {
        const { data: row, error } = await supabase
            .from("users").select("referred_by").eq("id", currentId).maybeSingle();
        if (error) throw error;
        const beneficiaryId = row?.referred_by;
        if (!beneficiaryId) break;

        const rate = levelRates[level - 1];
        const amount = money(baseAmount * rate / 100);
        if (amount > 0) {
            const { data: beneficiary } = await supabase
                .from("users").select("id, status").eq("id", beneficiaryId).maybeSingle();
            if (beneficiary && !isBlockedStatus(beneficiary.status)) {
                await adjustWallet(beneficiaryId, amount, "referral_commission",
                    `Level ${"ABC"[level - 1]} team commission`);
                const { error: insertError } = await supabase.from("referral_commissions").insert({
                    beneficiary_user_id: beneficiaryId,
                    source_user_id: buyer.id,
                    level, rate,
                    base_amount: baseAmount,
                    amount,
                    created_at: nowIso()
                });
                if (insertError) console.error("Commission record failed:", insertError.message);
                await notifyUser(beneficiaryId, "Team commission",
                    `You earned ${amount} coins (${rate}%) from a level ${"ABC"[level - 1]} team member's first package.`);
            }
        }
        currentId = beneficiaryId;
    }
}

async function purchasePackageHandler(req, res) {
    let pkg = null;
    try {
        const packageId = cleanText(req.params.id || req.body.packageId || req.body.package_id, 100);
        if (!packageId) return failure(res, "Choose a package.");

        const { data, error: packageError } = await supabase.from("packages")
            .select("*").eq("id", packageId).eq("active", true).maybeSingle();
        if (packageError) return handleDatabaseError(res, packageError);
        pkg = data;
        if (!pkg) return failure(res, "Package not found or unavailable.", 404);
        if (!packageIsAvailable(pkg)) {
            return failure(res, "This package is outside its scheduled availability period.", 403);
        }

        const price = money(pkg.price);
        if (!validAmount(price) || price < MIN_PACKAGE_AMOUNT) {
            return failure(res, "Package price is invalid.");
        }

        const { count: priorCount, error: countError } = await supabase.from("user_packages")
            .select("id", { count: "exact", head: true }).eq("user_id", req.user.id);
        if (countError) return handleDatabaseError(res, countError);

        await adjustWallet(req.user.id, -price, "package_purchase", `Package: ${pkg.name}`);

        const endsAt = new Date(Date.now() + Number(pkg.duration_days || 0) * 86400000).toISOString();
        const { data: purchase, error: purchaseError } = await supabase.from("user_packages").insert({
            user_id: req.user.id,
            package_id: pkg.id,
            amount: price,
            status: "active",
            starts_at: nowIso(),
            ends_at: endsAt,
            created_at: nowIso()
        }).select("*").single();

        if (purchaseError) {
            await adjustWallet(req.user.id, price, "refund", `Refund: ${pkg.name}`).catch(() => {});
            return handleDatabaseError(res, purchaseError);
        }

        try {
            if ((priorCount || 0) === 0) {
                await payFirstPurchaseCommissions(req.user, price);
            }
        } catch (commissionError) {
            console.error("Commission processing failed:", commissionError.message);
            await notifyAdmins("Commission processing failed",
                `Purchase ${purchase.id} by user ${req.user.id} needs a manual commission review.`, purchase.id);
        }

        try {
            await grantAutomaticReward(req.user.id, "upgrade_reward", `Package upgrade: ${pkg.name}`);
        } catch (rewardError) {
            console.error("Automatic upgrade reward failed:", rewardError.message);
        }

        await logAudit("PACKAGE_PURCHASED", { user_id: req.user.id, package_id: pkg.id, amount: price });
        return success(res, { purchase, practice_only: true }, "Package activated with practice coins.");
    } catch (error) {
        return sendError(res, error, "Could not purchase package.");
    }
}

app.post("/api/packages/purchase", requireUser, purchasePackageHandler);
app.post("/api/packages/:id/purchase", requireUser, purchasePackageHandler);

// ------------------------------------------------------------
// REFERRAL TEAM  (GET /api/referrals/me  and  /api/referrals)
// Level A = direct invites, B = their invites, C = third level.
// "Active" = the member has activated at least one package.
// ------------------------------------------------------------

async function buildTeam(rootUserId) {
    const rates = await getReferralRates();
    const rateList = [rates.A, rates.B, rates.C];
    const levels = [];
    let parents = [rootUserId];

    for (let depth = 1; depth <= 3; depth++) {
        let members = [];
        if (parents.length) {
            const { data, error } = await supabase.from("users")
                .select("id, name, phone, referred_by, status, created_at")
                .in("referred_by", parents)
                .order("created_at", { ascending: false });
            if (error) throw error;
            members = data || [];
        }

        let activeIds = new Set();
        if (members.length) {
            const { data: pk, error: pkError } = await supabase.from("user_packages")
                .select("user_id").in("user_id", members.map(m => m.id));
            if (pkError) throw pkError;
            activeIds = new Set((pk || []).map(r => r.user_id));
        }

        const mapped = members.map(m => ({
            id: m.id,
            name: m.name || "",
            phone: m.phone || "",
            status: m.status || "active",
            created_at: m.created_at,
            invited_by: m.referred_by,
            active: activeIds.has(m.id)
        }));
        const active = mapped.filter(m => m.active).length;

        levels.push({
            level: depth,
            label: "ABC"[depth - 1],
            rate: rateList[depth - 1],
            members: mapped,
            total: mapped.length,
            active,
            inactive: mapped.length - active
        });
        parents = members.map(m => m.id);
    }
    return levels;
}

async function referralHandler(req, res) {
    try {
        const levels = await buildTeam(req.user.id);

        const { data: commissions, error: commissionError } = await supabase
            .from("referral_commissions")
            .select("level, rate, amount, base_amount, created_at")
            .eq("beneficiary_user_id", req.user.id)
            .order("created_at", { ascending: false });
        if (commissionError && commissionError.code !== "42P01") {
            return handleDatabaseError(res, commissionError);
        }

        const referralCode = req.user.referral_code || "";
        const referralLink = referralCode
            ? `${req.protocol}://${req.get("host")}/?ref=${encodeURIComponent(referralCode)}`
            : "";
        const rates = await getReferralRates();

        return success(res, {
            referralCode,
            referralLink,
            levels,
            commissions: commissions || [],
            rates,
            totalTeam: levels.reduce((s, l) => s + l.total, 0),
            totalActive: levels.reduce((s, l) => s + l.active, 0),
            totalInactive: levels.reduce((s, l) => s + l.inactive, 0),
            active: levels.reduce((s, l) => s + l.active, 0),
            inactive: levels.reduce((s, l) => s + l.inactive, 0)
        });
    } catch (error) {
        return sendError(res, error, "Could not load your referral team.");
    }
}

app.get("/api/referrals/me", requireUser, referralHandler);
app.get("/api/referrals", requireUser, referralHandler);

// ------------------------------------------------------------
// PASSWORD RESET REQUESTS (user asks, admin sets a new password)
// Passwords are stored as one-way hashes, so nobody (including
// admins) can read a password. Admins reset it instead.
// ------------------------------------------------------------

app.post("/api/auth/forgot-password", async (req, res) => {
    try {
        const name = cleanText(req.body.name, 100);
        const phone = normalizePhone(req.body.phone);
        if (!name || !validPhone(phone)) {
            return failure(res, "Enter your full name and a valid phone number.");
        }

        const { data: user, error } = await supabase.from("users")
            .select("id, name, phone, role").eq("phone", phone).maybeSingle();
        if (error) return handleDatabaseError(res, error);

        // Same answer whether or not the account exists.
        const generic = "Request submitted. An administrator will review it.";
        if (!user || user.role === "admin" ||
            String(user.name || "").trim().toLowerCase() !== name.toLowerCase()) {
            return success(res, {}, generic);
        }

        const { data: open } = await supabase.from("password_requests").select("id")
            .eq("user_id", user.id).eq("status", "pending").maybeSingle();
        if (!open) {
            const { data: reqRow, error: insertError } = await supabase.from("password_requests")
                .insert({ user_id: user.id, name: user.name, phone: user.phone,
                          status: "pending", created_at: nowIso() })
                .select("id").single();
            if (insertError) return handleDatabaseError(res, insertError);
            await notifyAdmins("Password reset request",
                `${user.name} (${user.phone}) asked for a password reset.`, reqRow.id);
        }
        return success(res, {}, generic);
    } catch (error) {
        return sendError(res, error, "Could not submit request.");
    }
});

app.get("/api/admin/password-requests", requireAdmin, async (req, res) => {
    const { data, error } = await supabase.from("password_requests").select("*")
        .order("created_at", { ascending: false }).limit(200);
    if (error) return handleDatabaseError(res, error);
    return success(res, { requests: data || [] });
});

app.post("/api/admin/password-requests/resolve", requireAdmin, async (req, res) => {
    try {
        const requestId = cleanText(req.body.requestId, 100);
        const userId = cleanText(req.body.userId, 100);
        const newPassword = String(req.body.newPassword || "");
        if (newPassword.length < 8) {
            return failure(res, "New password must contain at least 8 characters.");
        }

        const hash = await bcrypt.hash(newPassword, 12);
        const { data: user, error } = await supabase.from("users")
            .update({ password_hash: hash, password: hash, updated_at: nowIso() })
            .eq("id", userId).select("id, name, phone").maybeSingle();
        if (error) return handleDatabaseError(res, error);
        if (!user) return failure(res, "User not found.", 404);

        if (requestId) {
            await supabase.from("password_requests")
                .update({ status: "resolved", resolved_at: nowIso() }).eq("id", requestId);
        }
        await notifyUser(userId, "Password updated", "An administrator reset your password.");
        await logAudit("ADMIN_PASSWORD_REQUEST_RESOLVED", { user_id: userId, request_id: requestId });
        return success(res, { user }, "Password reset successfully.");
    } catch (error) {
        return sendError(res, error, "Could not reset password.");
    }
});

// ------------------------------------------------------------
// USER REWARDS
// Types: team_reward, new_member_reward, upgrade_reward,
// meeting_reward, salary. Amounts are set by admins.
// new_member_reward and upgrade_reward can be auto-approved.
// ------------------------------------------------------------

const REWARD_TYPES = ["team_reward", "new_member_reward", "upgrade_reward", "meeting_reward", "salary"];

async function rewardsHandler(req, res) {
    try {
        const [configs, rewards, requests] = await Promise.all([
            supabase.from("reward_configs").select("*").eq("active", true),
            supabase.from("user_rewards").select("*").eq("user_id", req.user.id)
                .order("created_at", { ascending: false }),
            supabase.from("reward_requests").select("*").eq("user_id", req.user.id)
                .order("created_at", { ascending: false })
        ]);
        for (const r of [configs, rewards, requests]) {
            if (r.error) return handleDatabaseError(res, r.error);
        }
        return success(res, {
            configs: configs.data || [],
            rewards: rewards.data || [],
            requests: requests.data || []
        });
    } catch (error) {
        return sendError(res, error, "Could not load rewards.");
    }
}
app.get("/api/rewards/me", requireUser, rewardsHandler);
app.get("/api/rewards", requireUser, rewardsHandler);

app.post("/api/rewards/request", requireUser, async (req, res) => {
    try {
        const type = cleanText(req.body.type, 40).toLowerCase();
        const note = cleanText(req.body.note, 500);

        if (!REWARD_TYPES.includes(type)) return failure(res, "Choose a valid reward category.");
        if (type === "new_member_reward" || type === "upgrade_reward") {
            return failure(res, "This reward is credited automatically when you qualify.");
        }

        const { data: config, error: ce } = await supabase.from("reward_configs")
            .select("*").eq("type", type).eq("active", true).maybeSingle();
        if (ce) return handleDatabaseError(res, ce);
        if (!config) return failure(res, "This reward is not currently available.", 404);

        const { data: pending, error: pe } = await supabase.from("reward_requests").select("id")
            .eq("user_id", req.user.id).eq("type", type).eq("status", "pending").maybeSingle();
        if (pe) return handleDatabaseError(res, pe);
        if (pending) return failure(res, "You already have a pending request for this reward.", 409);

        const { data, error } = await supabase.from("reward_requests").insert({
            user_id: req.user.id, type, note, status: "pending", created_at: nowIso()
        }).select("*").single();
        if (error) return handleDatabaseError(res, error);

        await notifyAdmins("New reward request",
            `${type.replaceAll("_", " ")} requested by ${req.user.name || req.user.phone}`, data.id);
        return success(res, { request: data }, "Reward request sent to administrators.", 201);
    } catch (error) {
        return sendError(res, error, "Could not submit reward request.");
    }
});

// ============================================================
// ADMIN PANEL API
// ============================================================

// ------------------------------------------------------------
// ADMIN DASHBOARD / OVERVIEW
// ------------------------------------------------------------

app.get("/api/admin/dashboard", requireAdmin, async (req, res) => {
    try {
        const [users, purchases, rewardReqs, pwReqs, wallets, recent] = await Promise.all([
            supabase.from("users").select("id", { count: "exact", head: true }),
            supabase.from("user_packages").select("id", { count: "exact", head: true }),
            supabase.from("reward_requests").select("id", { count: "exact", head: true }).eq("status", "pending"),
            supabase.from("password_requests").select("id", { count: "exact", head: true }).eq("status", "pending"),
            supabase.from("wallets").select("balance"),
            supabase.from("users").select("id, name, phone, status, created_at")
                .order("created_at", { ascending: false }).limit(8)
        ]);
        for (const r of [users, purchases, rewardReqs, pwReqs, wallets, recent]) {
            if (r.error && r.error.code !== "42P01") return handleDatabaseError(res, r.error);
        }
        const coins = money((wallets.data || []).reduce((s, w) => s + Number(w.balance || 0), 0));
        return success(res, {
            stats: {
                totalUsers: users.count || 0,
                totalPackages: purchases.count || 0,
                pendingRewardRequests: rewardReqs.count || 0,
                pendingPasswordRequests: pwReqs.count || 0,
                coinsInCirculation: coins
            },
            recentUsers: recent.data || []
        });
    } catch (error) {
        return sendError(res, error, "Could not load admin overview.");
    }
});

// ------------------------------------------------------------
// ADMIN USERS: list/search, detail, team, ban/restore,
// password reset, coin balance
// ------------------------------------------------------------

app.get("/api/admin/users", requireAdmin, async (req, res) => {
    try {
        const search = cleanText(req.query.search, 100).replace(/[,%()*]/g, " ").trim();
        let query = supabase.from("users")
            .select("id, name, phone, role, referral_code, referred_by, status, created_at")
            .order("created_at", { ascending: false }).limit(500);
        if (search) {
            query = query.or(`name.ilike.%${search}%,phone.ilike.%${search}%,referral_code.ilike.%${search}%`);
        }
        const { data, error } = await query;
        if (error) return handleDatabaseError(res, error);
        const users = data || [];
        const ids = users.map(u => u.id);

        const [walletRes, pkgRes, allRes] = await Promise.all([
            ids.length ? supabase.from("wallets").select("user_id, balance").in("user_id", ids) : { data: [] },
            ids.length ? supabase.from("user_packages").select("user_id").in("user_id", ids) : { data: [] },
            supabase.from("users").select("id, referred_by")
        ]);
        for (const r of [walletRes, pkgRes, allRes]) if (r.error) return handleDatabaseError(res, r.error);

        const balances = new Map((walletRes.data || []).map(w => [w.user_id, Number(w.balance || 0)]));
        const pkgCount = new Map();
        for (const p of pkgRes.data || []) pkgCount.set(p.user_id, (pkgCount.get(p.user_id) || 0) + 1);

        const children = new Map();
        for (const row of allRes.data || []) {
            const parent = row.referred_by || "";
            if (!children.has(parent)) children.set(parent, []);
            children.get(parent).push(row.id);
        }
        const teamSize = id => {
            let parents = [id], total = 0;
            for (let d = 0; d < 3; d++) {
                const members = parents.flatMap(p => children.get(p) || []);
                total += members.length;
                parents = members;
            }
            return total;
        };

        const inviterIds = [...new Set(users.map(u => u.referred_by).filter(Boolean))];
        let inviters = [];
        if (inviterIds.length) {
            const r = await supabase.from("users").select("id, name, phone").in("id", inviterIds);
            if (r.error) return handleDatabaseError(res, r.error);
            inviters = r.data || [];
        }
        const inviterMap = new Map(inviters.map(u => [u.id, u]));

        return success(res, {
            users: users.map(u => ({
                ...u,
                balance: balances.get(u.id) || 0,
                packages_bought: pkgCount.get(u.id) || 0,
                team_size: teamSize(u.id),
                invited_by: inviterMap.get(u.referred_by) || null
            }))
        });
    } catch (error) {
        return sendError(res, error, "Could not load users.");
    }
});

app.get("/api/admin/users/:id", requireAdmin, async (req, res) => {
    try {
        const userId = cleanText(req.params.id, 100);
        const { data: user, error } = await supabase.from("users")
            .select("id, name, phone, role, referral_code, referred_by, status, created_at")
            .eq("id", userId).maybeSingle();
        if (error) return handleDatabaseError(res, error);
        if (!user) return failure(res, "User not found.", 404);

        const [wallet, inviter, invitees, packages, transactions, levels] = await Promise.all([
            supabase.from("wallets").select("balance").eq("user_id", userId).maybeSingle(),
            user.referred_by
                ? supabase.from("users").select("id, name, phone").eq("id", user.referred_by).maybeSingle()
                : { data: null },
            supabase.from("users").select("id, name, phone, status, created_at").eq("referred_by", userId),
            supabase.from("user_packages").select("*, packages(name)").eq("user_id", userId)
                .order("created_at", { ascending: false }).limit(20),
            supabase.from("transactions").select("*").eq("user_id", userId)
                .order("created_at", { ascending: false }).limit(20),
            buildTeam(userId)
        ]);
        for (const r of [wallet, inviter, invitees, packages, transactions]) {
            if (r.error) return handleDatabaseError(res, r.error);
        }

        return success(res, {
            user: { ...user, balance: Number(wallet.data?.balance || 0) },
            invited_by: inviter.data || null,
            invited_users: invitees.data || [],
            team: levels,
            team_size: levels.reduce((s, l) => s + l.total, 0),
            packages: packages.data || [],
            transactions: transactions.data || []
        });
    } catch (error) {
        return sendError(res, error, "Could not load user details.");
    }
});

app.get("/api/admin/users/:id/team", requireAdmin, async (req, res) => {
    try {
        const levels = await buildTeam(cleanText(req.params.id, 100));
        return success(res, { levels });
    } catch (error) {
        return sendError(res, error, "Could not load user team.");
    }
});

// Ban, suspend, disable or restore. Restore = status "active".
app.post("/api/admin/users/:id/status", requireAdmin, async (req, res) => {
    try {
        const userId = cleanText(req.params.id, 100);
        const status = cleanText(req.body.status, 30).toLowerCase();
        if (!["active", "banned", "suspended", "disabled"].includes(status)) {
            return failure(res, "Invalid user status.");
        }
        if (userId === req.admin.sub) return failure(res, "You cannot change your own status.");

        const { data: target } = await supabase.from("users").select("role").eq("id", userId).maybeSingle();
        if (target?.role === "admin") return failure(res, "Administrator accounts cannot be banned here.", 403);

        const { data, error } = await supabase.from("users")
            .update({ status, updated_at: nowIso() }).eq("id", userId)
            .select("id, name, phone, status").maybeSingle();
        if (error) return handleDatabaseError(res, error);
        if (!data) return failure(res, "User not found.", 404);

        await logAudit("ADMIN_USER_STATUS_CHANGED", { user_id: userId, status });
        return success(res, { user: data }, `User status changed to ${status}.`);
    } catch (error) {
        return sendError(res, error, "Could not update user status.");
    }
});

app.post("/api/admin/users/:id/reset-password", requireAdmin, async (req, res) => {
    try {
        const userId = cleanText(req.params.id, 100);
        const newPassword = String(req.body.newPassword || "");
        if (newPassword.length < 8) return failure(res, "New password must contain at least 8 characters.");

        const hash = await bcrypt.hash(newPassword, 12);
        const { data, error } = await supabase.from("users")
            .update({ password_hash: hash, password: hash, updated_at: nowIso() }).eq("id", userId)
            .select("id, name, phone").maybeSingle();
        if (error) return handleDatabaseError(res, error);
        if (!data) return failure(res, "User not found.", 404);

        await logAudit("ADMIN_USER_PASSWORD_RESET", { user_id: userId });
        return success(res, { user: data }, "User password reset successfully.");
    } catch (error) {
        return sendError(res, error, "Could not reset user password.");
    }
});

// Adjust or set a user's PRACTICE coin balance.
app.post("/api/admin/users/:id/balance", requireAdmin, async (req, res) => {
    try {
        const userId = cleanText(req.params.id, 100);
        const amount = Number(req.body.amount);
        const mode = cleanText(req.body.mode || "adjust", 20);
        const note = cleanText(req.body.note, 300);

        if (!Number.isFinite(amount) || !["adjust", "set"].includes(mode) ||
            (mode === "adjust" && amount === 0) || (mode === "set" && amount < 0)) {
            return failure(res, "Enter a valid balance adjustment.");
        }

        const { data: wallet, error: we } = await supabase.from("wallets")
            .select("balance").eq("user_id", userId).maybeSingle();
        if (we) return handleDatabaseError(res, we);
        if (!wallet) return failure(res, "User wallet not found.", 404);

        const delta = mode === "set" ? money(amount - Number(wallet.balance || 0)) : money(amount);
        if (delta === 0) return success(res, { balance: Number(wallet.balance) }, "Balance unchanged.");

        const balance = await adjustWallet(userId, delta, "admin_adjustment",
            note || "Administrator coin adjustment");
        await notifyUser(userId, "Balance updated",
            `An administrator ${delta > 0 ? "added" : "removed"} ${Math.abs(delta)} coins.`);
        await logAudit("ADMIN_BALANCE_ADJUSTED", { user_id: userId, mode, delta, balance_after: balance, note });
        return success(res, { balance }, "User balance updated.");
    } catch (error) {
        return sendError(res, error, "Could not update user balance.");
    }
});

// ------------------------------------------------------------
// ADMIN PACKAGES (create, edit, schedule, deactivate)
// ------------------------------------------------------------

function parseSchedule(value) {
    if (value === undefined) return undefined;
    if (!value) return null;
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) throw new AppError("Invalid schedule date.");
    return d.toISOString();
}

app.get("/api/admin/packages", requireAdmin, async (req, res) => {
    const { data, error } = await supabase.from("packages").select("*")
        .order("created_at", { ascending: false });
    if (error) return handleDatabaseError(res, error);
    return success(res, { packages: (data || []).map(formatPackage) });
});

app.get("/api/admin/packages/:id", requireAdmin, async (req, res) => {
    const { data, error } = await supabase.from("packages").select("*")
        .eq("id", cleanText(req.params.id, 100)).maybeSingle();
    if (error) return handleDatabaseError(res, error);
    if (!data) return failure(res, "Package not found.", 404);
    return success(res, { package: formatPackage(data) });
});

app.post("/api/admin/packages", requireAdmin, async (req, res) => {
    try {
        const name = cleanText(req.body.name, 100);
        const durationDays = Number(req.body.duration_days ?? req.body.durationDays);
        const price = money(req.body.price);
        const dailyRate = Number(req.body.daily_reward_rate ?? req.body.daily_return ?? 0);
        const startsAt = parseSchedule(req.body.starts_at) ?? null;
        const endsAt = parseSchedule(req.body.ends_at) ?? null;

        if (!name) return failure(res, "Package name is required.");
        if (!Number.isInteger(durationDays) || durationDays < 1 || durationDays > 3650) {
            return failure(res, "Enter a valid package duration.");
        }
        if (!validAmount(price) || price < MIN_PACKAGE_AMOUNT) return failure(res, "Enter a valid package price.");
        if (!Number.isFinite(dailyRate) || dailyRate < 0 || dailyRate > 100) {
            return failure(res, "Enter a valid daily rate (0-100).");
        }
        if (startsAt && endsAt && new Date(endsAt) <= new Date(startsAt)) {
            return failure(res, "The end date must be after the start date.");
        }

        const { data, error } = await supabase.from("packages").insert({
            name, duration_days: durationDays, price,
            daily_reward_rate: dailyRate,
            description: cleanText(req.body.description, 1000),
            starts_at: startsAt, ends_at: endsAt,
            active: req.body.active !== false,
            created_at: nowIso()
        }).select("*").single();
        if (error) return handleDatabaseError(res, error);

        await logAudit("ADMIN_PACKAGE_CREATED", { package_id: data.id, name });
        return success(res, { package: formatPackage(data) }, "Package created.", 201);
    } catch (error) {
        return sendError(res, error, "Could not create package.");
    }
});

app.put("/api/admin/packages/:id", requireAdmin, async (req, res) => {
    try {
        const patch = { updated_at: nowIso() };
        if (req.body.name !== undefined) {
            patch.name = cleanText(req.body.name, 100);
            if (!patch.name) return failure(res, "Package name is required.");
        }
        if (req.body.price !== undefined) {
            const price = money(req.body.price);
            if (!validAmount(price)) return failure(res, "Enter a valid package price.");
            patch.price = price;
        }
        if (req.body.duration_days !== undefined) {
            const days = Number(req.body.duration_days);
            if (!Number.isInteger(days) || days < 1 || days > 3650) return failure(res, "Invalid package duration.");
            patch.duration_days = days;
        }
        const rateInput = req.body.daily_reward_rate ?? req.body.daily_return;
        if (rateInput !== undefined) {
            const rate = Number(rateInput);
            if (!Number.isFinite(rate) || rate < 0 || rate > 100) return failure(res, "Invalid daily rate.");
            patch.daily_reward_rate = rate;
        }
        if (req.body.description !== undefined) patch.description = cleanText(req.body.description, 1000);
        if (req.body.active !== undefined) patch.active = Boolean(req.body.active);
        const s = parseSchedule(req.body.starts_at);
        const e = parseSchedule(req.body.ends_at);
        if (s !== undefined) patch.starts_at = s;
        if (e !== undefined) patch.ends_at = e;

        const { data, error } = await supabase.from("packages").update(patch)
            .eq("id", cleanText(req.params.id, 100)).select("*").maybeSingle();
        if (error) return handleDatabaseError(res, error);
        if (!data) return failure(res, "Package not found.", 404);

        await logAudit("ADMIN_PACKAGE_UPDATED", { package_id: data.id });
        return success(res, { package: formatPackage(data) }, "Package updated.");
    } catch (error) {
        return sendError(res, error, "Could not update package.");
    }
});

app.delete("/api/admin/packages/:id", requireAdmin, async (req, res) => {
    const { data, error } = await supabase.from("packages")
        .update({ active: false, updated_at: nowIso() })
        .eq("id", cleanText(req.params.id, 100)).select("*").maybeSingle();
    if (error) return handleDatabaseError(res, error);
    if (!data) return failure(res, "Package not found.", 404);
    await logAudit("ADMIN_PACKAGE_DEACTIVATED", { package_id: data.id });
    return success(res, { package: data }, "Package deactivated.");
});

app.get("/api/admin/purchases", requireAdmin, async (req, res) => {
    const { data, error } = await supabase.from("user_packages")
        .select("*, users(name, phone), packages(name)")
        .order("created_at", { ascending: false }).limit(500);
    if (error) return handleDatabaseError(res, error);
    return success(res, { purchases: data || [] });
});

// ------------------------------------------------------------
// ADMIN REFERRALS (rates + commission history)
// ------------------------------------------------------------

app.get("/api/admin/referrals", requireAdmin, async (req, res) => {
    try {
        const { data, error } = await supabase.from("referral_commissions")
            .select("*").order("created_at", { ascending: false }).limit(500);
        if (error && error.code !== "42P01") return handleDatabaseError(res, error);
        const rows = data || [];

        const ids = [...new Set(rows.flatMap(r => [r.beneficiary_user_id, r.source_user_id]).filter(Boolean))];
        let names = new Map();
        if (ids.length) {
            const u = await supabase.from("users").select("id, name, phone").in("id", ids);
            if (u.error) return handleDatabaseError(res, u.error);
            names = new Map((u.data || []).map(x => [x.id, x]));
        }
        const { count: totalReferrals } = await supabase.from("users")
            .select("id", { count: "exact", head: true }).not("referred_by", "is", null);

        return success(res, {
            rates: await getReferralRates(),
            totalReferrals: totalReferrals || 0,
            totalCommissions: money(rows.reduce((s, r) => s + Number(r.amount || 0), 0)),
            commissions: rows.map(r => ({
                ...r,
                referrer: names.get(r.beneficiary_user_id) || null,
                source: names.get(r.source_user_id) || null
            }))
        });
    } catch (error) {
        return sendError(res, error, "Could not load referrals.");
    }
});

app.put("/api/admin/referral-rates", requireAdmin, async (req, res) => {
    try {
        const rates = {
            A: Number(req.body.A ?? req.body.a),
            B: Number(req.body.B ?? req.body.b),
            C: Number(req.body.C ?? req.body.c)
        };
        for (const v of Object.values(rates)) {
            if (!Number.isFinite(v) || v < 0 || v > 100) return failure(res, "Rates must be between 0 and 100.");
        }
        const { error } = await supabase.from("platform_settings")
            .upsert({ key: "referral_rates", value: rates, updated_at: nowIso() }, { onConflict: "key" });
        if (error) return handleDatabaseError(res, error);
        await logAudit("ADMIN_REFERRAL_RATES_UPDATED", rates);
        return success(res, { rates }, "Commission rates saved.");
    } catch (error) {
        return sendError(res, error, "Could not save rates.");
    }
});

// ------------------------------------------------------------
// ADMIN REWARDS (amounts, auto-approve, review requests)
// ------------------------------------------------------------

app.get("/api/admin/reward-configs", requireAdmin, async (req, res) => {
    const { data, error } = await supabase.from("reward_configs").select("*").order("type");
    if (error) return handleDatabaseError(res, error);
    return success(res, { configs: data || [] });
});

app.put("/api/admin/reward-configs/:type", requireAdmin, async (req, res) => {
    try {
        const type = cleanText(req.params.type, 40).toLowerCase();
        if (!REWARD_TYPES.includes(type)) return failure(res, "Unknown reward type.");
        const amount = Number(req.body.amount);
        if (!Number.isFinite(amount) || amount < 0) return failure(res, "Reward amount must be zero or greater.");

        const { data, error } = await supabase.from("reward_configs").upsert({
            type, amount: money(amount),
            active: req.body.active !== false,
            auto_approve: Boolean(req.body.auto_approve),
            details: cleanText(req.body.details, 500),
            updated_at: nowIso()
        }, { onConflict: "type" }).select("*").single();
        if (error) return handleDatabaseError(res, error);

        await logAudit("ADMIN_REWARD_CONFIG_UPDATED", { type, amount });
        return success(res, { config: data }, "Reward configuration saved.");
    } catch (error) {
        return sendError(res, error, "Could not save reward configuration.");
    }
});

app.get("/api/admin/reward-requests", requireAdmin, async (req, res) => {
    const status = cleanText(req.query.status, 20);
    let q = supabase.from("reward_requests").select("*, users(name, phone)")
        .order("created_at", { ascending: false }).limit(500);
    if (status) q = q.eq("status", status);
    const { data, error } = await q;
    if (error) return handleDatabaseError(res, error);
    return success(res, { requests: data || [] });
});

app.post("/api/admin/reward-requests/:id/review", requireAdmin, async (req, res) => {
    try {
        const id = cleanText(req.params.id, 100);
        const approved = req.body.approved !== undefined
            ? Boolean(req.body.approved)
            : String(req.body.status || "").toLowerCase() === "approved";

        // Claim the request first so it can only be paid once.
        const { data: request, error: re } = await supabase.from("reward_requests")
            .update({ status: approved ? "approved" : "rejected", reviewed_at: nowIso() })
            .eq("id", id).eq("status", "pending").select("*").maybeSingle();
        if (re) return handleDatabaseError(res, re);
        if (!request) return failure(res, "Reward request not found or already reviewed.", 404);

        if (approved) {
            const { data: config } = await supabase.from("reward_configs")
                .select("amount").eq("type", request.type).maybeSingle();
            const amount = money(config?.amount || 0);

            const { data: rewardRow, error: rewardError } = await supabase.from("user_rewards").insert({
                user_id: request.user_id, type: request.type, amount,
                status: "approved", note: request.note || "", created_at: nowIso()
            }).select("id").single();
            if (rewardError) {
                // FIX: put the request back so it can be reviewed again.
                await supabase.from("reward_requests")
                    .update({ status: "pending", reviewed_at: null }).eq("id", id);
                return handleDatabaseError(res, rewardError);
            }
            if (amount > 0) {
                try {
                    await adjustWallet(request.user_id, amount, "reward",
                        `${request.type.replaceAll("_", " ")} reward`);
                } catch (walletError) {
                    // FIX: undo the reward record and re-open the request.
                    await supabase.from("user_rewards").delete().eq("id", rewardRow.id);
                    await supabase.from("reward_requests")
                        .update({ status: "pending", reviewed_at: null }).eq("id", id);
                    throw walletError;
                }
            }
        }

        await notifyUser(request.user_id,
            approved ? "Reward request approved" : "Reward request rejected",
            approved
                ? `Your ${request.type.replaceAll("_", " ")} reward was approved and credited.`
                : `Your ${request.type.replaceAll("_", " ")} reward request was rejected.`);
        await logAudit("ADMIN_REWARD_REVIEWED", { request_id: id, approved });
        return success(res, { request }, approved ? "Reward request approved." : "Reward request rejected.");
    } catch (error) {
        return sendError(res, error, "Could not review reward request.");
    }
});

// ------------------------------------------------------------
// ADMIN NOTIFICATIONS (inbox + broadcast to users)
// ------------------------------------------------------------

app.get("/api/admin/notifications", requireAdmin, async (req, res) => {
    const { data, error } = await supabase.from("admin_notifications").select("*")
        .order("created_at", { ascending: false }).limit(100);
    if (error) return handleDatabaseError(res, error);
    return success(res, { notifications: data || [] });
});

app.post("/api/admin/notifications/read-all", requireAdmin, async (req, res) => {
    const { error } = await supabase.from("admin_notifications")
        .update({ is_read: true }).eq("is_read", false);
    if (error) return handleDatabaseError(res, error);
    return success(res, {}, "Notifications marked as read.");
});

app.post("/api/admin/notify", requireAdmin, async (req, res) => {
    try {
        const title = cleanText(req.body.title, 120);
        const message = cleanText(req.body.message, 1000);
        const target = cleanText(req.body.target || "all", 20);
        if (!title || !message) return failure(res, "Enter a title and a message.");

        let ids = [];
        if (target === "user") {
            ids = [cleanText(req.body.userId, 100)].filter(Boolean);
        } else {
            let q = supabase.from("users").select("id").eq("role", "user");
            if (target === "active") q = q.eq("status", "active");
            const { data, error } = await q;
            if (error) return handleDatabaseError(res, error);
            ids = (data || []).map(u => u.id);
        }
        if (!ids.length) return failure(res, "No matching users.", 404);

        for (let i = 0; i < ids.length; i += 500) {
            const rows = ids.slice(i, i + 500).map(user_id => ({
                user_id, title, message, is_read: false, created_at: nowIso()
            }));
            const { error } = await supabase.from("user_notifications").insert(rows);
            if (error) return handleDatabaseError(res, error);
        }
        await logAudit("ADMIN_BROADCAST", { target, count: ids.length, title });
        return success(res, { sent: ids.length }, `Notification sent to ${ids.length} user(s).`);
    } catch (error) {
        return sendError(res, error, "Could not send notification.");
    }
});

// ------------------------------------------------------------
// ADMIN SETTINGS: customer service, channel, join message,
// starting coins, referral rates
// ------------------------------------------------------------

const EDITABLE_SETTINGS = [
    "support_telegram", "support_channel", "join_recommendation",
    "starting_coins", "referral_rates"
];

app.get("/api/admin/settings", requireAdmin, async (req, res) => {
    const { data, error } = await supabase.from("platform_settings")
        .select("key, value").in("key", EDITABLE_SETTINGS);
    if (error) return handleDatabaseError(res, error);
    return success(res, { settings: Object.fromEntries((data || []).map(r => [r.key, r.value])) });
});

app.put("/api/admin/settings", requireAdmin, async (req, res) => {
    try {
        const rows = Object.entries(req.body || {})
            .filter(([key]) => EDITABLE_SETTINGS.includes(key))
            .map(([key, value]) => ({ key, value, updated_at: nowIso() }));
        if (!rows.length) return failure(res, "No supported settings supplied.");

        for (const row of rows) {
            if (["support_telegram", "support_channel"].includes(row.key)) {
                const v = String(row.value || "");
                if (v && !/^https:\/\//i.test(v)) return failure(res, "Links must start with https://");
            }
            if (row.key === "starting_coins" && !(Number(row.value) >= 0)) {
                return failure(res, "Starting coins must be zero or greater.");
            }
        }
        const { error } = await supabase.from("platform_settings").upsert(rows, { onConflict: "key" });
        if (error) return handleDatabaseError(res, error);

        await logAudit("ADMIN_PLATFORM_SETTINGS_UPDATED", { keys: rows.map(r => r.key) });
        return success(res, {}, "Platform settings updated.");
    } catch (error) {
        return sendError(res, error, "Could not update platform settings.");
    }
});

app.get("/api/admin/logs", requireAdmin, async (req, res) => {
    const { data, error } = await supabase.from("admin_logs").select("*")
        .order("created_at", { ascending: false }).limit(200);
    if (error) return handleDatabaseError(res, error);
    return success(res, { logs: data || [] });
});

// ------------------------------------------------------------
// API NOT FOUND, FRONTEND FALLBACK, ERROR HANDLER
// ------------------------------------------------------------

app.use("/api", (req, res) => failure(res, "API endpoint not found.", 404));

// FIX: works on Express 4 and 5 (no wildcard path syntax needed).
app.use((req, res, next) => {
    if (req.method !== "GET") return next();
    return res.sendFile(path.join(PUBLIC_DIR, "index.html"), error => {
        if (error) {
            console.error("Frontend file error:", error.message);
            if (!res.headersSent) {
                res.status(404).send("Trade Market frontend not found. Check public/index.html.");
            }
        }
    });
});

app.use((error, req, res, next) => {
    console.error("Unhandled server error:", error);
    if (res.headersSent) return next(error);
    return failure(res, "An unexpected server error occurred.", 500);
});

// ------------------------------------------------------------
// START SERVER
// ------------------------------------------------------------

async function startServer() {
    try {
        console.log("--------------------------------------");
        console.log("Starting Trade Market (practice coins)...");
        console.log("--------------------------------------");
        console.log("Supabase URL:", SUPABASE_URL);

        const { error } = await supabase.from("users").select("id").limit(1);
        if (error) {
            console.error("Supabase connection test failed:", error.message);
            if (/invalid api key/i.test(error.message)) {
                console.error("-> The key in .env is rejected by this project.");
                console.error("   Use the service_role (or secret) key of THIS project and run:");
                console.error("   npm install @supabase/supabase-js@latest");
            }
            if (/fetch failed/i.test(error.message)) {
                console.error("-> Cannot reach Supabase. Check your internet / DNS / VPN and the SUPABASE_URL.");
            }
            process.exit(1);
        }
        console.log("Supabase database connected.");

        try {
            await ensureAdminAccount();
        } catch (adminError) {
            console.error("Admin bootstrap failed:", adminError.message);
            console.error("-> Run the SQL at the bottom of this file, then restart.");
        }

        app.listen(PORT, () => {
            console.log(`Server: http://localhost:${PORT}`);
            console.log(`Health: http://localhost:${PORT}/api/health`);
            console.log(`Web:    ${PUBLIC_DIR}`);
            console.log("--------------------------------------");
        });
    } catch (error) {
        console.error("Server startup failed:", error?.cause?.code || error);
        console.error("-> Likely a network problem reaching Supabase. Try again, switch DNS/VPN, or check SUPABASE_URL.");
        process.exit(1);
    }
}

startServer();

/* ============================================================
   SQL TO RUN ONCE IN SUPABASE (SQL editor)
   ============================================================

   -- password columns (fixes the NOT NULL error on register)
   alter table users add column if not exists password_hash text;
   alter table users alter column password drop not null;
   update users set password_hash = password
     where password_hash is null and password is not null;

   alter table referral_commissions
     add column if not exists source_user_id uuid,
     add column if not exists base_amount numeric default 0;

   alter table user_packages
     add column if not exists status text default 'active',
     add column if not exists amount numeric default 0,
     add column if not exists starts_at timestamptz,
     add column if not exists ends_at timestamptz;

   create table if not exists password_requests (
     id uuid primary key default gen_random_uuid(),
     user_id uuid references users(id) on delete cascade,
     name text, phone text,
     status text default 'pending',
     created_at timestamptz default now(),
     resolved_at timestamptz
   );

   -- The admin account is now created automatically from .env
   -- (ADMIN_PHONE + ADMIN_PASSWORD_HASH). To promote an existing
   -- account by hand instead:
   -- update users set role = 'admin' where phone = 'YOUR_PHONE';

   -- NOTE: the admin tables use joins like users(name, phone) and
   -- packages(name). user_packages.user_id, user_packages.package_id
   -- and reward_requests.user_id must be foreign keys, otherwise
   -- those admin pages show a "relationship" error.
   ============================================================ */