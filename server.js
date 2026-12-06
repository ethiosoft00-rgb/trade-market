// ============================================================
// TRADE MARKET BACKEND (PRACTICE-COIN VERSION)  -  COMPLETE server.js
//
//  - Auth (users + admin through the same login form)
//  - Packages, wallet (coins + birr), transactions, team commissions, rewards
//  - Daily "collect" of every active package's earnings (once / 24h PER PACKAGE)
//  - Package purchase needs: approved birr deposit OR enough coins bought on P2P
//  - Deposit + withdraw requests (admin approved), coin <-> birr exchange
//  - P2P MARKET: instant trades from wallet balances, fee goes to the admin wallet
//  - DAILY TRADING REWARDS: admin-adjustable gifts for daily buy/sell volume
//  - GAMES: admin posts game links, users play with auto-filled login
//  - Admin panel API: users, packages, market, finance, games, settings
//  - Support links (Telegram customer service, channel, WhatsApp): login required
//
// System rate: 1000 coins = 100 birr (admins can change it).
// Currency: Ethiopian birr (ETB) only.
//
// NOTE: every join uses attach() (no Supabase embedded selects), so the error
// "Could not find a relationship between ... in the schema cache" cannot happen.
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

if (typeof net.setDefaultAutoSelectFamilyAttemptTimeout === "function") {
    net.setDefaultAutoSelectFamilyAttemptTimeout(2000);
}

// ------------------------------------------------------------
// CONFIGURATION
// ------------------------------------------------------------

const app = express();
const PORT = Number(process.env.PORT || 5000);

const MIN_PACKAGE_AMOUNT = 1;
const DEFAULT_STARTING_COINS = 1000;
const DEFAULT_REFERRAL_RATES = { A: 15, B: 2, C: 1 };

const P2P_METHODS = ["CBE", "BOA", "Telebirr"];
const DEFAULT_P2P = { fee: 1, refPrice: 100, minPrice: 80, maxPrice: 130 };
const DEFAULT_FINANCE = { minDeposit: 10, minWithdraw: 50, maxWithdraw: 0, maxWithdrawDay: 0 }; // 0 = no limit
const DEFAULT_MIN_P2P_BUY = 2000;
const MAX_OPEN_OFFERS_PER_USER = 10;
const DAY_MS = 24 * 3600 * 1000;

// Shown in Wallet > Deposit until an administrator edits them.
const DEFAULT_ACCOUNTS = [
    { bank: "CBE", number: "1000676405058", name: "Trade Market" },
    { bank: "BOA", number: "189018436", name: "Trade Market" },
    { bank: "Telebirr", number: "0928151586", name: "Trade Market" }
];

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
    app.set("trust proxy", Number(process.env.TRUST_PROXY) || 1);
}
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true, limit: "2mb" }));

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

// API limiter (per IP). The live P2P wave polls once per second.
const requestCounts = new Map();
app.use("/api", (req, res, next) => {
    const key = req.ip || "unknown";
    const now = Date.now();
    const windowMs = 60 * 1000;
    const maxRequests = 600;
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

// Joins rows with another table WITHOUT needing a foreign key in Supabase.
async function attach(rows, { table, fk, as, cols = "id, name, phone, status" }) {
    const list = Array.isArray(rows) ? rows : [];
    const ids = [...new Set(list.map(r => r[fk]).filter(Boolean))];
    if (!ids.length) return list.map(r => ({ ...r, [as]: null }));
    const { data, error } = await supabase.from(table).select(cols).in("id", ids);
    if (error) throw error;
    const map = new Map((data || []).map(x => [x.id, x]));
    return list.map(r => ({ ...r, [as]: map.get(r[fk]) || null }));
}

// ------------------------------------------------------------
// PASSWORD HELPERS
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

function sendError(res, error, fallback = "Something went wrong.") {
    if (error instanceof AppError) return failure(res, error.message, error.status);
    console.error(fallback, error);
    return failure(res, error?.message && error?.code ? `${fallback} (${error.message})` : fallback, 500);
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
// PLATFORM SETTINGS
// ------------------------------------------------------------

async function getSetting(key, fallback = null) {
    const { data, error } = await supabase
        .from("platform_settings").select("value").eq("key", key).maybeSingle();
    if (error) throw error;
    return data && data.value !== null && data.value !== undefined ? data.value : fallback;
}

async function setSetting(key, value) {
    const { error } = await supabase.from("platform_settings")
        .upsert({ key, value, updated_at: nowIso() }, { onConflict: "key" });
    if (error) throw error;
}

async function getReferralRates() {
    const stored = await getSetting("referral_rates", null);
    const rates = { ...DEFAULT_REFERRAL_RATES, ...(stored && typeof stored === "object" ? stored : {}) };
    return { A: Number(rates.A), B: Number(rates.B), C: Number(rates.C) };
}

async function getP2PSettings() {
    const stored = await getSetting("p2p_settings", null);
    const s = { ...DEFAULT_P2P, ...(stored && typeof stored === "object" ? stored : {}) };
    return {
        fee: Number(s.fee),
        refPrice: Number(s.refPrice),
        minPrice: Number(s.minPrice),
        maxPrice: Number(s.maxPrice)
    };
}

async function getPaymentAccounts() {
    const list = await getSetting("payment_accounts", []);
    return Array.isArray(list) && list.length ? list : DEFAULT_ACCOUNTS;
}

async function getFinanceSettings() {
    const stored = await getSetting("finance_settings", null);
    const s = { ...DEFAULT_FINANCE, ...(stored && typeof stored === "object" ? stored : {}) };
    return {
        minDeposit: Number(s.minDeposit),
        minWithdraw: Number(s.minWithdraw),
        maxWithdraw: Number(s.maxWithdraw || 0),
        maxWithdrawDay: Number(s.maxWithdrawDay || 0)
    };
}

// A user may buy packages only after an approved deposit OR buying enough coins on P2P.
async function packageEligibility(userId) {
    const minBuy = Number(await getSetting("min_p2p_buy", DEFAULT_MIN_P2P_BUY));
    const dep = await supabase.from("deposit_requests").select("id", { count: "exact", head: true })
        .eq("user_id", userId).eq("status", "approved");
    if (dep.error) throw dep.error;
    if ((dep.count || 0) > 0) return { ok: true, minBuy, bought: 0 };
    const tr = await supabase.from("p2p_trades").select("coins")
        .eq("buyer_id", userId).eq("status", "completed");
    if (tr.error) throw tr.error;
    const bought = money((tr.data || []).reduce((s, t) => s + Number(t.coins || 0), 0));
    return { ok: bought >= minBuy, minBuy, bought };
}

// birr paid for a number of coins at a price (birr per 1000 coins)
function birrFor(coinsAmount, pricePer1000) {
    return money(Number(coinsAmount) * Number(pricePer1000) / 1000);
}

// The admin account that receives the P2P market fee (first admin created).
let feeAccountId = null;
async function getFeeAccountId() {
    if (feeAccountId) return feeAccountId;
    const { data, error } = await supabase.from("users").select("id")
        .eq("role", "admin").order("created_at", { ascending: true }).limit(1);
    if (error) throw error;
    feeAccountId = data?.[0]?.id || null;
    return feeAccountId;
}

// ------------------------------------------------------------
// ADMIN ACCOUNT BOOTSTRAP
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
        // make sure the admin has a wallet (it receives the market fees)
        const { data: w } = await supabase.from("wallets").select("user_id").eq("user_id", existing.id).maybeSingle();
        if (!w) await supabase.from("wallets").insert({ user_id: existing.id, balance: 0, created_at: nowIso() });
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
// WALLET ENGINE  (two balances: coins and birr)
// ------------------------------------------------------------

async function adjustBalance(userId, delta, type, description = "", currency = "coin") {
    const column = currency === "birr" ? "birr_balance" : "balance";
    const label = currency === "birr" ? "birr" : "practice coins";
    delta = money(delta);

    for (let attempt = 0; attempt < 6; attempt++) {
        const { data: wallet, error } = await supabase
            .from("wallets").select(column).eq("user_id", userId).maybeSingle();
        if (error) throw error;
        if (!wallet) throw new AppError("Wallet not found.", 404);

        const raw = wallet[column] ?? 0;
        const next = money(money(raw) + delta);
        if (next < 0) throw new AppError(`Not enough ${label}.`, 400);

        const { data: updated, error: updateError } = await supabase
            .from("wallets")
            .update({ [column]: next, updated_at: nowIso() })
            .eq("user_id", userId)
            .eq(column, raw)
            .select(column)
            .maybeSingle();
        if (updateError) throw updateError;

        if (updated) {
            const { error: txError } = await supabase.from("transactions").insert({
                user_id: userId,
                type,
                amount: delta,
                currency: currency === "birr" ? "birr" : "coin",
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

const adjustWallet = (userId, delta, type, description = "") =>
    adjustBalance(userId, delta, type, description, "coin");
const adjustBirr = (userId, delta, type, description = "") =>
    adjustBalance(userId, delta, type, description, "birr");

// Runs compensation steps (newest first) after a failed multi-step operation.
async function runUndo(undo) {
    for (const step of undo.reverse()) {
        try { await step(); } catch (e) { console.error("Undo step failed:", e.message); }
    }
}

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
// SUPPORT LINKS (login required: Telegram customer service,
// Telegram channel, WhatsApp customer service)
// ------------------------------------------------------------

app.get("/api/support-links", requireUser, async (req, res) => {
    try {
        const { data, error } = await supabase.from("platform_settings").select("key, value")
            .in("key", ["support_telegram", "support_channel", "support_whatsapp", "join_recommendation"]);
        if (error) return handleDatabaseError(res, error);
        const s = Object.fromEntries((data || []).map(r => [r.key, r.value]));
        return success(res, {
            links: {
                telegram: s.support_telegram || "https://t.me/TE21HUSH",
                channel: s.support_channel || "https://t.me/Lucky21_Wheel",
                whatsapp: s.support_whatsapp || "",
                channel_recommendation: s.join_recommendation ||
                    "Join our official Telegram channel now! Announcements, rewards and market news are posted there first."
            }
        });
    } catch (error) {
        return sendError(res, error, "Could not load support links.");
    }
});

// ------------------------------------------------------------
// REGISTRATION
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
                password: passwordHash,
                referral_code: referralCode,
                referred_by: referredBy,
                role: "user",
                status: "active",
                created_at: nowIso()
            })
            .select("id, name, phone, role, status, referral_code, created_at")
            .single();
        if (insertError) return handleDatabaseError(res, insertError);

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
// UNIFIED LOGIN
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
// WALLET + DASHBOARD + TRANSACTIONS + NOTIFICATIONS
// ------------------------------------------------------------

app.get("/api/wallet", requireUser, async (req, res) => {
    try {
        const { data: wallet, error } = await supabase
            .from("wallets").select("*").eq("user_id", req.user.id).maybeSingle();
        if (error) return handleDatabaseError(res, error);
        const balance = Number(wallet?.balance || 0);
        const birr = Number(wallet?.birr_balance || 0);
        const p2p = await getP2PSettings();
        return success(res, {
            balance, birr_balance: birr, rate: p2p.refPrice,
            wallet: { ...(wallet || {}), balance, birr_balance: birr }
        });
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
            supabase.from("wallets").select("*").eq("user_id", req.user.id).maybeSingle(),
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
            birr_balance: Number(wallet.data?.birr_balance || 0),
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
// PACKAGES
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

// How much a purchased package pays per day and when it can next be collected.
function collectInfo(up) {
    const rate = Number(up.packages?.daily_reward_rate || 0);
    const amount = money(Number(up.amount || 0) * rate / 100);
    const start = new Date(up.starts_at || up.created_at).getTime();
    const last = up.last_collected_at ? new Date(up.last_collected_at).getTime() : 0;
    const endsAt = up.ends_at ? new Date(up.ends_at).getTime() : Infinity;
    const nextAt = (last || start) + DAY_MS;
    const active = String(up.status || "active") === "active";
    return {
        daily_amount: amount,
        next_collect_at: nextAt,
        ready: active && amount > 0 && nextAt <= Date.now() && last < endsAt,
        finished: active && last >= endsAt
    };
}

app.get("/api/packages", requireUser, async (req, res) => {
    try {
        const { data, error } = await supabase.from("packages").select("*")
            .eq("active", true).order("duration_days", { ascending: true });
        if (error) return handleDatabaseError(res, error);
        const elig = await packageEligibility(req.user.id);
        return success(res, {
            packages: (data || []).filter(p => packageIsAvailable(p)).map(formatPackage),
            eligible: elig.ok,
            eligibility: elig,
            notice: "Packages use virtual practice coins only."
        });
    } catch (error) {
        return sendError(res, error, "Could not load packages.");
    }
});

app.get("/api/packages/my", requireUser, async (req, res) => {
    try {
        const { data, error } = await supabase.from("user_packages")
            .select("*").eq("user_id", req.user.id)
            .order("created_at", { ascending: false });
        if (error) return handleDatabaseError(res, error);
        const rows = await attach(data || [], { table: "packages", fk: "package_id", as: "packages", cols: "*" });
        return success(res, { packages: rows.map(r => ({ ...r, ...collectInfo(r) })) });
    } catch (error) {
        return sendError(res, error, "Could not load your packages.");
    }
});

// ---- collect package earnings (once every 24 hours per package) ----

async function loadCollectable(userId) {
    const { data, error } = await supabase.from("user_packages")
        .select("*").eq("user_id", userId).eq("status", "active");
    if (error) throw error;
    const rows = await attach(data || [], { table: "packages", fk: "package_id", as: "packages", cols: "id, name, daily_reward_rate" });
    const items = [];
    for (const up of rows) {
        const info = collectInfo(up);
        if (info.finished) {
            await supabase.from("user_packages").update({ status: "completed" })
                .eq("id", up.id).eq("status", "active");
            continue;
        }
        items.push({ up, ...info });
    }
    return items;
}

app.get("/api/packages/collect-status", requireUser, async (req, res) => {
    try {
        const items = await loadCollectable(req.user.id);
        const ready = items.filter(i => i.ready);
        const waiting = items.filter(i => !i.ready && i.daily_amount > 0).map(i => i.next_collect_at);
        return success(res, {
            active_count: items.length,
            ready_count: ready.length,
            ready_amount: money(ready.reduce((s, i) => s + i.daily_amount, 0)),
            per_day: money(items.reduce((s, i) => s + i.daily_amount, 0)),
            next_at: waiting.length ? Math.min(...waiting) : 0
        });
    } catch (error) {
        return sendError(res, error, "Could not load collect status.");
    }
});

const collectLocks = new Set();

app.post("/api/packages/collect", requireUser, async (req, res) => {
    if (collectLocks.has(req.user.id)) return failure(res, "Please wait a moment.", 429);
    collectLocks.add(req.user.id);
    try {
        const items = (await loadCollectable(req.user.id)).filter(i => i.ready);
        if (!items.length) {
            return failure(res, "Nothing to collect yet. Each package can be collected once every 24 hours.");
        }

        let total = 0, count = 0;
        for (const item of items) {
            const previous = item.up.last_collected_at;
            let claim = supabase.from("user_packages")
                .update({ last_collected_at: nowIso() })
                .eq("id", item.up.id).eq("status", "active");
            claim = previous ? claim.eq("last_collected_at", previous) : claim.is("last_collected_at", null);
            const { data: claimed, error } = await claim.select("id").maybeSingle();
            if (error) throw error;
            if (!claimed) continue; // collected in another tab

            try {
                await adjustWallet(req.user.id, item.daily_amount, "package_collect",
                    `Daily earnings: ${item.up.packages?.name || "package"}`);
            } catch (walletError) {
                await supabase.from("user_packages").update({ last_collected_at: previous || null }).eq("id", item.up.id);
                throw walletError;
            }
            total = money(total + item.daily_amount);
            count += 1;
        }
        if (!count) return failure(res, "Nothing to collect yet.");

        const { data: wallet } = await supabase.from("wallets").select("balance").eq("user_id", req.user.id).maybeSingle();
        return success(res, { amount: total, packages: count, balance: Number(wallet?.balance || 0) },
            `You collected ${total} coins from ${count} package(s).`);
    } catch (error) {
        return sendError(res, error, "Could not collect earnings.");
    } finally {
        collectLocks.delete(req.user.id);
    }
});

// ---- collect ONE package (its own button, once every 24 hours) ----
app.post("/api/packages/my/:id/collect", requireUser, async (req, res) => {
    if (collectLocks.has(req.user.id)) return failure(res, "Please wait a moment.", 429);
    collectLocks.add(req.user.id);
    try {
        const id = cleanText(req.params.id, 100);
        const { data: row, error } = await supabase.from("user_packages").select("*")
            .eq("id", id).eq("user_id", req.user.id).eq("status", "active").maybeSingle();
        if (error) return handleDatabaseError(res, error);
        if (!row) return failure(res, "Package not found or not active.", 404);

        const [up] = await attach([row], { table: "packages", fk: "package_id", as: "packages", cols: "id, name, daily_reward_rate" });
        const info = collectInfo(up);

        if (info.finished) {
            await supabase.from("user_packages").update({ status: "completed" }).eq("id", up.id).eq("status", "active");
            return failure(res, "This package has finished.");
        }
        if (!info.ready) {
            return failure(res, "Already collected. You can collect this package again 24 hours after the last collect.");
        }

        const previous = up.last_collected_at;
        let claim = supabase.from("user_packages")
            .update({ last_collected_at: nowIso() })
            .eq("id", up.id).eq("status", "active");
        claim = previous ? claim.eq("last_collected_at", previous) : claim.is("last_collected_at", null);
        const { data: claimed, error: claimError } = await claim.select("id").maybeSingle();
        if (claimError) throw claimError;
        if (!claimed) return failure(res, "Already collected.");

        try {
            await adjustWallet(req.user.id, info.daily_amount, "package_collect",
                `Daily earnings: ${up.packages?.name || "package"}`);
        } catch (walletError) {
            await supabase.from("user_packages").update({ last_collected_at: previous || null }).eq("id", up.id);
            throw walletError;
        }

        const { data: wallet } = await supabase.from("wallets").select("balance").eq("user_id", req.user.id).maybeSingle();
        return success(res, { amount: info.daily_amount, balance: Number(wallet?.balance || 0) },
            `You collected ${info.daily_amount} coins from ${up.packages?.name || "your package"}.`);
    } catch (error) {
        return sendError(res, error, "Could not collect earnings.");
    } finally {
        collectLocks.delete(req.user.id);
    }
});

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

        // A package needs an approved deposit OR enough coins bought on the P2P market.
        const elig = await packageEligibility(req.user.id);
        if (!elig.ok) {
            return failure(res,
                `To activate a package, first deposit birr (approved by an administrator) or buy at least ${elig.minBuy} coins on the P2P Market. You have bought ${elig.bought} so far.`, 403);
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
// REFERRAL TEAM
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

        // a member is ACTIVE only after buying at least one package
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
// PASSWORD RESET REQUESTS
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
// FINANCE (user side): deposit, withdraw, coin <-> birr exchange
//
//  - Deposit: user pays an admin account outside the app, then submits
//    the amount + transaction reference. An admin approves it and the
//    birr is added to the user's birr balance.
//  - Withdraw: birr only. The amount is held at once; an admin pays it
//    out and marks it paid (or rejects it and the birr is returned).
//  - Coins cannot be withdrawn. They must first be exchanged to birr
//    (system rate: 1000 coins = 100 birr by default).
// ============================================================

app.get("/api/finance/info", requireUser, async (req, res) => {
    try {
        const [wallet, accounts, settings, p2p, deposits, withdrawals] = await Promise.all([
            supabase.from("wallets").select("*").eq("user_id", req.user.id).maybeSingle(),
            getPaymentAccounts(),
            getFinanceSettings(),
            getP2PSettings(),
            supabase.from("deposit_requests").select("*").eq("user_id", req.user.id)
                .order("created_at", { ascending: false }).limit(30),
            supabase.from("withdraw_requests").select("*").eq("user_id", req.user.id)
                .order("created_at", { ascending: false }).limit(30)
        ]);
        for (const r of [wallet, deposits, withdrawals]) {
            if (r.error) return handleDatabaseError(res, r.error);
        }
        return success(res, {
            balance: Number(wallet.data?.balance || 0),
            birr_balance: Number(wallet.data?.birr_balance || 0),
            rate: p2p.refPrice,
            accounts: accounts.map(a => ({
                bank: cleanText(a.bank, 60), number: cleanText(a.number, 60), name: cleanText(a.name, 100)
            })),
            methods: P2P_METHODS,
            min_deposit: settings.minDeposit,
            min_withdraw: settings.minWithdraw,
            max_withdraw: settings.maxWithdraw,
            max_withdraw_day: settings.maxWithdrawDay,
            deposits: deposits.data || [],
            withdrawals: withdrawals.data || []
        });
    } catch (error) {
        return sendError(res, error, "Could not load wallet information.");
    }
});

app.post("/api/finance/deposit", requireUser, async (req, res) => {
    try {
        const amount = money(req.body.amount);
        const method = cleanText(req.body.method, 60);
        const reference = cleanText(req.body.reference, 80);
        const senderName = cleanText(req.body.sender_name, 100);

        const [accounts, settings] = await Promise.all([getPaymentAccounts(), getFinanceSettings()]);
        const allowed = accounts.map(a => String(a.bank || "").toLowerCase());
        if (!allowed.includes(method.toLowerCase())) return failure(res, "Choose a valid payment method.");
        if (!validAmount(amount) || amount < settings.minDeposit) {
            return failure(res, `Minimum deposit is ${settings.minDeposit} birr.`);
        }
        if (!reference) return failure(res, "Enter the transaction reference or the sender account number.");

        const { data: dup, error: dupError } = await supabase.from("deposit_requests").select("id")
            .eq("reference", reference).in("status", ["pending", "approved"]).limit(1);
        if (dupError) return handleDatabaseError(res, dupError);
        if (dup?.length) return failure(res, "This transaction reference was already submitted.", 409);

        const { count, error: countError } = await supabase.from("deposit_requests")
            .select("id", { count: "exact", head: true }).eq("user_id", req.user.id).eq("status", "pending");
        if (countError) return handleDatabaseError(res, countError);
        if ((count || 0) >= 5) return failure(res, "You already have 5 pending deposits. Please wait for approval.");

        const { data, error } = await supabase.from("deposit_requests").insert({
            user_id: req.user.id, amount, method, reference, sender_name: senderName,
            status: "pending", created_at: nowIso()
        }).select("id").single();
        if (error) return handleDatabaseError(res, error);

        await notifyAdmins("New deposit request",
            `${req.user.name || req.user.phone} deposited ${amount} birr via ${method} (ref ${reference}).`, data.id);
        return success(res, {}, "Deposit submitted. An administrator will confirm it soon.", 201);
    } catch (error) {
        return sendError(res, error, "Could not submit deposit.");
    }
});

app.post("/api/finance/withdraw", requireUser, async (req, res) => {
    let held = 0;
    try {
        const amount = money(req.body.amount);
        const method = cleanText(req.body.method, 20);
        const accountNumber = cleanText(req.body.account_number, 60);
        const accountName = cleanText(req.body.account_name, 100);
        const settings = await getFinanceSettings();

        if (!P2P_METHODS.includes(method)) return failure(res, "Choose CBE, BOA or Telebirr.");
        if (!validAmount(amount) || amount < settings.minWithdraw) {
            return failure(res, `Minimum withdrawal is ${settings.minWithdraw} birr.`);
        }
        if (settings.maxWithdraw > 0 && amount > settings.maxWithdraw) {
            return failure(res, `Maximum withdrawal per request is ${settings.maxWithdraw} birr.`);
        }
        if (settings.maxWithdrawDay > 0) {
            const { startIso } = addisDay();
            const { data: todayRows, error: todayError } = await supabase.from("withdraw_requests")
                .select("amount").eq("user_id", req.user.id)
                .in("status", ["pending", "approved"]).gte("created_at", startIso);
            if (todayError) return handleDatabaseError(res, todayError);
            const used = money((todayRows || []).reduce((sum, w) => sum + Number(w.amount || 0), 0));
            if (money(used + amount) > settings.maxWithdrawDay) {
                return failure(res, `Daily withdrawal limit is ${settings.maxWithdrawDay} birr. You already requested ${used} birr today.`);
            }
        }
        if (!accountNumber || !accountName) return failure(res, "Enter your account number and account name.");

        await adjustBirr(req.user.id, -amount, "withdraw", `Withdrawal request via ${method}`);
        held = amount;

        const { data, error } = await supabase.from("withdraw_requests").insert({
            user_id: req.user.id, amount, method,
            account_number: accountNumber, account_name: accountName,
            status: "pending", created_at: nowIso()
        }).select("id").single();
        if (error) {
            await adjustBirr(req.user.id, held, "withdraw_refund", "Withdrawal failed: birr returned").catch(() => {});
            return handleDatabaseError(res, error);
        }

        await notifyAdmins("New withdrawal request",
            `${req.user.name || req.user.phone} wants ${amount} birr via ${method}.`, data.id);
        return success(res, {}, "Withdrawal requested. Your birr is held until an administrator pays it.", 201);
    } catch (error) {
        return sendError(res, error, "Could not request withdrawal.");
    }
});

// System exchange at the reference rate (no fee).
app.post("/api/finance/exchange", requireUser, async (req, res) => {
    const undo = [];
    try {
        const direction = req.body.direction === "birr_to_coins" ? "birr_to_coins" : "coins_to_birr";
        const amount = money(req.body.amount);
        if (!validAmount(amount)) return failure(res, "Enter an amount.");
        const { refPrice } = await getP2PSettings();

        if (direction === "coins_to_birr") {
            const birr = birrFor(amount, refPrice);
            if (birr <= 0) return failure(res, "Amount is too small.");
            await adjustWallet(req.user.id, -amount, "exchange", `Exchanged ${amount} coins to ${birr} birr`);
            undo.push(() => adjustWallet(req.user.id, amount, "refund", "Exchange failed: coins returned"));
            await adjustBirr(req.user.id, birr, "exchange", `Exchanged ${amount} coins to ${birr} birr`);
            return success(res, { coins: amount, birr }, `Exchanged ${amount} coins for ${birr} birr.`);
        }

        const coinsAmount = money(amount * 1000 / refPrice);
        if (coinsAmount <= 0) return failure(res, "Amount is too small.");
        await adjustBirr(req.user.id, -amount, "exchange", `Exchanged ${amount} birr to ${coinsAmount} coins`);
        undo.push(() => adjustBirr(req.user.id, amount, "refund", "Exchange failed: birr returned"));
        await adjustWallet(req.user.id, coinsAmount, "exchange", `Exchanged ${amount} birr to ${coinsAmount} coins`);
        return success(res, { coins: coinsAmount, birr: amount }, `Exchanged ${amount} birr for ${coinsAmount} coins.`);
    } catch (error) {
        await runUndo(undo);
        return sendError(res, error, "Could not exchange.");
    }
});

// ============================================================
// P2P MARKET (user side)
//
//  - SELL offer: the seller's coins are locked when the offer is posted.
//  - BUY offer: the buyer's birr (coins x price) is locked when posted.
//  - Anyone can answer an offer. The trade is instant:
//      buyer pays birr -> seller gets the birr -> buyer gets the coins
//      minus the market fee (taken from the coins the buyer receives).
//  - The fee is credited to the admin wallet (the platform commission).
//  - Cancelling an offer returns what is still locked.
// ============================================================

// Atomically takes `coins` from an offer. Returns the birr value of the take.
async function claimOfferCoins(offerId, coins) {
    for (let attempt = 0; attempt < 6; attempt++) {
        const { data: offer, error } = await supabase.from("p2p_offers")
            .select("*").eq("id", offerId).maybeSingle();
        if (error) throw error;
        if (!offer || offer.status !== "open") throw new AppError("This offer is no longer available.", 404);

        const remaining = money(offer.remaining);
        if (coins > remaining) throw new AppError("Not enough coins left in this offer.");
        if (coins < Number(offer.min_coins || 1) && coins !== remaining) {
            throw new AppError(`Minimum per trade is ${offer.min_coins} coins.`);
        }

        const next = money(remaining - coins);
        const lockedBirr = money(offer.locked_birr || 0);
        let birr = birrFor(coins, offer.price_per_1000);
        let nextLocked = lockedBirr;
        if (offer.side === "buy") {
            birr = next <= 0 ? lockedBirr : Math.min(lockedBirr, birr);
            nextLocked = money(lockedBirr - birr);
        }

        const patch = { remaining: next, status: next <= 0 ? "closed" : "open", updated_at: nowIso() };
        if (offer.side === "buy") patch.locked_birr = nextLocked;

        const { data: updated, error: updateError } = await supabase.from("p2p_offers")
            .update(patch).eq("id", offerId).eq("status", "open").eq("remaining", offer.remaining)
            .select("id").maybeSingle();
        if (updateError) throw updateError;
        if (updated) return { offer, birr };
    }
    throw new AppError("This offer is busy. Please try again.", 409);
}

// Puts coins/birr back into an offer after a failed trade.
async function restoreOffer(offerId, coins, birr) {
    for (let attempt = 0; attempt < 6; attempt++) {
        const { data: offer } = await supabase.from("p2p_offers")
            .select("id, side, remaining, locked_birr, status").eq("id", offerId).maybeSingle();
        if (!offer || !["open", "closed"].includes(offer.status)) return;
        const patch = { remaining: money(Number(offer.remaining) + coins), status: "open", updated_at: nowIso() };
        if (offer.side === "buy") patch.locked_birr = money(Number(offer.locked_birr || 0) + birr);
        const { data: updated } = await supabase.from("p2p_offers")
            .update(patch).eq("id", offerId).eq("remaining", offer.remaining)
            .in("status", ["open", "closed"]).select("id").maybeSingle();
        if (updated) return;
    }
}

// Cancels an offer and gives back whatever is still locked.
async function refundOffer(offerId, ownerId = null) {
    let q = supabase.from("p2p_offers")
        .update({ status: "cancelled", updated_at: nowIso() })
        .eq("id", offerId).eq("status", "open");
    if (ownerId) q = q.eq("user_id", ownerId);
    const { data: offer, error } = await q.select("*").maybeSingle();
    if (error) throw error;
    if (!offer) throw new AppError("Offer not found or already closed.", 404);

    try {
        if (offer.side === "sell" && Number(offer.remaining) > 0) {
            await adjustWallet(offer.user_id, Number(offer.remaining), "p2p_refund",
                "P2P sell offer cancelled: coins returned");
        }
        if (offer.side === "buy" && Number(offer.locked_birr || 0) > 0) {
            await adjustBirr(offer.user_id, Number(offer.locked_birr), "p2p_refund",
                "P2P buy offer cancelled: birr returned");
        }
    } catch (walletError) {
        await supabase.from("p2p_offers").update({ status: "open", updated_at: nowIso() }).eq("id", offer.id);
        throw walletError;
    }
    return offer;
}

app.get("/api/p2p/me", requireUser, async (req, res) => {
    try {
        const [{ data: wallet, error }, settings] = await Promise.all([
            supabase.from("wallets").select("*").eq("user_id", req.user.id).maybeSingle(),
            getP2PSettings()
        ]);
        if (error) return handleDatabaseError(res, error);
        return success(res, {
            market_balance: Number(wallet?.balance || 0),
            birr_balance: Number(wallet?.birr_balance || 0),
            settings
        });
    } catch (error) {
        return sendError(res, error, "Could not load market info.");
    }
});

app.get("/api/p2p/offers", requireUser, async (req, res) => {
    try {
        const side = req.query.side === "buy" ? "buy" : "sell";
        const q = cleanText(req.query.q, 60).toLowerCase();

        const { data, error } = await supabase.from("p2p_offers")
            .select("id, user_id, side, remaining, price_per_1000, min_coins")
            .eq("status", "open").eq("side", side).gt("remaining", 0).limit(300);
        if (error) return handleDatabaseError(res, error);

        const rows = await attach(data || [], { table: "users", fk: "user_id", as: "users", cols: "id, name, status" });
        let list = rows.filter(o => !isBlockedStatus(o.users?.status));
        if (q) {
            list = list.filter(o =>
                String(o.users?.name || "").toLowerCase().includes(q) ||
                String(o.remaining).includes(q) ||
                String(o.price_per_1000).includes(q));
        }
        list.sort((a, b) => side === "sell"
            ? Number(a.price_per_1000) - Number(b.price_per_1000)
            : Number(b.price_per_1000) - Number(a.price_per_1000));

        return success(res, {
            offers: list.map(o => ({
                id: o.id,
                user: o.users?.name || "Trader",
                side: o.side,
                remaining: Number(o.remaining),
                price_per_1000: Number(o.price_per_1000),
                min_coins: Number(o.min_coins || 1),
                mine: o.user_id === req.user.id
            }))
        });
    } catch (error) {
        return sendError(res, error, "Could not load offers.");
    }
});

app.post("/api/p2p/offers", requireUser, async (req, res) => {
    const undo = [];
    try {
        const side = req.body.side === "buy" ? "buy" : req.body.side === "sell" ? "sell" : "";
        const coinsAmount = money(req.body.coins);
        const price = Number(req.body.price_per_1000);
        const minCoins = money(req.body.min_coins || 1);
        const settings = await getP2PSettings();

        if (!side) return failure(res, "Choose buy or sell.");
        if (!validAmount(coinsAmount) || coinsAmount < 1) return failure(res, "Enter at least 1 coin.");
        if (!Number.isFinite(price) || price < settings.minPrice || price > settings.maxPrice) {
            return failure(res, `Price must be between ${settings.minPrice} and ${settings.maxPrice} birr per 1000 coins.`);
        }
        if (!(minCoins >= 1) || minCoins > coinsAmount) {
            return failure(res, "Minimum per trade must be between 1 and your coin amount.");
        }

        const { count, error: countError } = await supabase.from("p2p_offers")
            .select("id", { count: "exact", head: true })
            .eq("user_id", req.user.id).eq("status", "open");
        if (countError) return handleDatabaseError(res, countError);
        if ((count || 0) >= MAX_OPEN_OFFERS_PER_USER) {
            return failure(res, `You can have at most ${MAX_OPEN_OFFERS_PER_USER} open offers.`);
        }

        let lockedBirr = 0;
        if (side === "sell") {
            await adjustWallet(req.user.id, -coinsAmount, "p2p_escrow", "P2P sell offer: coins locked");
            undo.push(() => adjustWallet(req.user.id, coinsAmount, "p2p_refund", "P2P offer failed: coins returned"));
        } else {
            lockedBirr = birrFor(coinsAmount, price);
            await adjustBirr(req.user.id, -lockedBirr, "p2p_escrow", "P2P buy offer: birr locked");
            undo.push(() => adjustBirr(req.user.id, lockedBirr, "p2p_refund", "P2P offer failed: birr returned"));
        }

        const { data: offer, error } = await supabase.from("p2p_offers").insert({
            user_id: req.user.id, side,
            coins: coinsAmount, remaining: coinsAmount,
            price_per_1000: money(price), min_coins: minCoins,
            method: "Wallet", account: "",
            locked_birr: lockedBirr,
            status: "open", created_at: nowIso()
        }).select("id").single();
        if (error) {
            await runUndo(undo);
            return handleDatabaseError(res, error);
        }
        depthCache.at = 0; // wave updates immediately
        return success(res, { offer }, "Offer posted.", 201);
    } catch (error) {
        await runUndo(undo);
        return sendError(res, error, "Could not post offer.");
    }
});

app.post("/api/p2p/offers/:id/cancel", requireUser, async (req, res) => {
    try {
        await refundOffer(cleanText(req.params.id, 100), req.user.id);
        depthCache.at = 0;
        return success(res, {}, "Offer cancelled.");
    } catch (error) {
        return sendError(res, error, "Could not cancel offer.");
    }
});

// Answer someone's offer: instant trade from wallet balances.
app.post("/api/p2p/offers/:id/trade", requireUser, async (req, res) => {
    const undo = [];
    try {
        const offerId = cleanText(req.params.id, 100);
        const coinsAmount = money(req.body.coins);
        if (!validAmount(coinsAmount)) return failure(res, "Enter the number of coins.");

        const { data: offerRow, error: oe } = await supabase.from("p2p_offers")
            .select("*").eq("id", offerId).maybeSingle();
        if (oe) return handleDatabaseError(res, oe);
        if (!offerRow || offerRow.status !== "open") return failure(res, "This offer is no longer available.", 404);
        if (offerRow.user_id === req.user.id) return failure(res, "You cannot trade with your own offer.");
        const [offer] = await attach([offerRow], { table: "users", fk: "user_id", as: "users", cols: "id, name, status" });
        if (isBlockedStatus(offer.users?.status)) return failure(res, "This trader is unavailable.", 403);

        const settings = await getP2PSettings();
        const feeCoins = money(coinsAmount * settings.fee / 100);
        const netCoins = money(coinsAmount - feeCoins);

        const buyerId = offer.side === "sell" ? req.user.id : offer.user_id;
        const sellerId = offer.side === "sell" ? offer.user_id : req.user.id;

        // 1) take the coins from the offer
        const claim = await claimOfferCoins(offerId, coinsAmount);
        const birr = claim.birr;
        undo.push(() => restoreOffer(offerId, coinsAmount, claim.offer.side === "buy" ? birr : 0));

        if (offer.side === "sell") {
            // 2a) I am the buyer: my birr pays the seller (seller's coins are already locked)
            await adjustBirr(buyerId, -birr, "p2p_buy", `P2P purchase: ${coinsAmount} coins for ${birr} birr`);
            undo.push(() => adjustBirr(buyerId, birr, "p2p_refund", "P2P trade failed: birr returned"));
            await adjustBirr(sellerId, birr, "p2p_sell", `P2P sale: ${coinsAmount} coins for ${birr} birr`);
            undo.push(() => adjustBirr(sellerId, -birr, "p2p_refund", "P2P trade failed: birr removed"));
        } else {
            // 2b) I am the seller: my coins are taken (buyer's birr is already locked)
            await adjustWallet(sellerId, -coinsAmount, "p2p_sell", `P2P sale: ${coinsAmount} coins for ${birr} birr`);
            undo.push(() => adjustWallet(sellerId, coinsAmount, "p2p_refund", "P2P trade failed: coins returned"));
            await adjustBirr(sellerId, birr, "p2p_sell", `P2P sale: ${coinsAmount} coins for ${birr} birr`);
            undo.push(() => adjustBirr(sellerId, -birr, "p2p_refund", "P2P trade failed: birr removed"));
        }

        // 3) buyer receives the coins minus the fee
        await adjustWallet(buyerId, netCoins, "p2p_buy", `P2P purchase: ${coinsAmount} coins (fee ${feeCoins})`);
        undo.push(() => adjustWallet(buyerId, -netCoins, "p2p_refund", "P2P trade failed: coins removed"));

        // 4) record the trade
        const { data: trade, error: te } = await supabase.from("p2p_trades").insert({
            offer_id: offerId,
            buyer_id: buyerId, seller_id: sellerId,
            coins: coinsAmount, birr, fee_coins: feeCoins,
            price_per_1000: Number(offer.price_per_1000), method: "Wallet",
            seller_account: "",
            status: "completed",
            completed_at: nowIso(), expires_at: nowIso(), created_at: nowIso()
        }).select("id").single();
        if (te) throw te;

        // 5) the market fee (commission) goes to the platform's admin wallet
        if (feeCoins > 0) {
            try {
                const feeId = await getFeeAccountId();
                if (feeId) await adjustWallet(feeId, feeCoins, "p2p_fee", `Market fee from trade ${trade.id}`);
            } catch (feeError) {
                console.error("Fee credit failed:", feeError.message);
            }
        }

        depthCache.at = 0; // wave updates immediately

        // 6) daily trading rewards (never blocks or undoes a finished trade)
        try {
            await processTradeRewards(buyerId, "buy");
            await processTradeRewards(sellerId, "sell");
        } catch (rewardError) {
            console.error("Trade reward failed:", rewardError.message);
        }

        await notifyUser(offer.user_id, "P2P trade completed",
            offer.side === "sell"
                ? `You sold ${coinsAmount} coins and received ${birr} birr.`
                : `You bought ${netCoins} coins for ${birr} birr (fee ${feeCoins} coins).`);
        return success(res, { trade, coins: netCoins, birr, fee_coins: feeCoins }, "Trade completed.", 201);
    } catch (error) {
        await runUndo(undo);
        return sendError(res, error, "Could not complete trade.");
    }
});

app.get("/api/p2p/trades", requireUser, async (req, res) => {
    try {
        const me = req.user.id;
        const { data, error } = await supabase.from("p2p_trades").select("*")
            .or(`buyer_id.eq.${me},seller_id.eq.${me}`)
            .order("created_at", { ascending: false }).limit(50);
        if (error) return handleDatabaseError(res, error);
        const rows = data || [];

        const otherIds = [...new Set(rows.map(t => t.buyer_id === me ? t.seller_id : t.buyer_id))];
        let people = new Map();
        if (otherIds.length) {
            const u = await supabase.from("users").select("id, name").in("id", otherIds);
            if (u.error) return handleDatabaseError(res, u.error);
            people = new Map((u.data || []).map(x => [x.id, x]));
        }

        return success(res, {
            trades: rows.map(t => {
                const buyer = t.buyer_id === me;
                return {
                    id: t.id,
                    role: buyer ? "buyer" : "seller",
                    status: t.status,
                    coins: Number(t.coins),
                    birr: Number(t.birr),
                    fee_coins: Number(t.fee_coins || 0),
                    created_at: t.created_at,
                    counterparty: people.get(buyer ? t.seller_id : t.buyer_id)?.name || "Trader"
                };
            })
        });
    } catch (error) {
        return sendError(res, error, "Could not load trades.");
    }
});

// My open offers (so I can cancel them)
app.get("/api/p2p/my-offers", requireUser, async (req, res) => {
    try {
        const { data, error } = await supabase.from("p2p_offers")
            .select("id, side, remaining, price_per_1000, created_at")
            .eq("user_id", req.user.id).eq("status", "open")
            .order("created_at", { ascending: false });
        if (error) return handleDatabaseError(res, error);
        return success(res, { offers: data || [] });
    } catch (error) {
        return sendError(res, error, "Could not load your offers.");
    }
});

// Live order-book depth for the wave chart (cached for 1 second).
let depthCache = { at: 0, data: { buys: [], sells: [] } };
app.get("/api/p2p/depth", requireUser, async (req, res) => {
    try {
        if (Date.now() - depthCache.at > 1000) {
            const { data, error } = await supabase.from("p2p_offers")
                .select("side, price_per_1000, remaining")
                .eq("status", "open").gt("remaining", 0).limit(1000);
            if (error) return handleDatabaseError(res, error);
            const rows = data || [];
            depthCache = {
                at: Date.now(),
                data: {
                    buys: rows.filter(o => o.side === "buy")
                        .map(o => ({ price: Number(o.price_per_1000), coins: Number(o.remaining) })),
                    sells: rows.filter(o => o.side === "sell")
                        .map(o => ({ price: Number(o.price_per_1000), coins: Number(o.remaining) }))
                }
            };
        }
        return success(res, depthCache.data);
    } catch (error) {
        return sendError(res, error, "Could not load market depth.");
    }
});
// Recent completed trades (anonymous) for the dashboard price chart.
app.get("/api/p2p/recent-trades", requireUser, async (req, res) => {
    try {
        const { data, error } = await supabase.from("p2p_trades")
            .select("coins, birr, price_per_1000, created_at")
            .eq("status", "completed")
            .order("created_at", { ascending: false }).limit(60);
        if (error) return handleDatabaseError(res, error);
        return success(res, {
            trades: (data || []).reverse().map(t => ({
                price_per_1000: Number(t.price_per_1000),
                coins: Number(t.coins),
                birr: Number(t.birr),
                created_at: t.created_at
            }))
        });
    } catch (error) {
        return sendError(res, error, "Could not load recent trades.");
    }
});

// ============================================================
// ADMIN PANEL API
// ============================================================

app.get("/api/admin/dashboard", requireAdmin, async (req, res) => {
    try {
        const [users, purchases, rewardReqs, pwReqs, wallets, recent, deps, wds] = await Promise.all([
            supabase.from("users").select("id", { count: "exact", head: true }),
            supabase.from("user_packages").select("id", { count: "exact", head: true }),
            supabase.from("reward_requests").select("id", { count: "exact", head: true }).eq("status", "pending"),
            supabase.from("password_requests").select("id", { count: "exact", head: true }).eq("status", "pending"),
            supabase.from("wallets").select("*"),
            supabase.from("users").select("id, name, phone, status, created_at")
                .order("created_at", { ascending: false }).limit(8),
            supabase.from("deposit_requests").select("id", { count: "exact", head: true }).eq("status", "pending"),
            supabase.from("withdraw_requests").select("id", { count: "exact", head: true }).eq("status", "pending")
        ]);
        for (const r of [users, purchases, rewardReqs, pwReqs, wallets, recent, deps, wds]) {
            if (r.error && r.error.code !== "42P01") return handleDatabaseError(res, r.error);
        }
        const rows = wallets.data || [];
        return success(res, {
            stats: {
                totalUsers: users.count || 0,
                totalPackages: purchases.count || 0,
                pendingRewardRequests: rewardReqs.count || 0,
                pendingPasswordRequests: pwReqs.count || 0,
                pendingDeposits: deps.count || 0,
                pendingWithdrawals: wds.count || 0,
                coinsInCirculation: money(rows.reduce((s, w) => s + Number(w.balance || 0), 0)),
                birrHeld: money(rows.reduce((s, w) => s + Number(w.birr_balance || 0), 0))
            },
            recentUsers: recent.data || []
        });
    } catch (error) {
        return sendError(res, error, "Could not load admin overview.");
    }
});

// ---------------- users ----------------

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
            ids.length ? supabase.from("wallets").select("*").in("user_id", ids) : { data: [] },
            ids.length ? supabase.from("user_packages").select("user_id").in("user_id", ids) : { data: [] },
            supabase.from("users").select("id, referred_by")
        ]);
        for (const r of [walletRes, pkgRes, allRes]) if (r.error) return handleDatabaseError(res, r.error);

        const wallets = new Map((walletRes.data || []).map(w => [w.user_id, w]));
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
                balance: Number(wallets.get(u.id)?.balance || 0),
                birr_balance: Number(wallets.get(u.id)?.birr_balance || 0),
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
            supabase.from("wallets").select("*").eq("user_id", userId).maybeSingle(),
            user.referred_by
                ? supabase.from("users").select("id, name, phone").eq("id", user.referred_by).maybeSingle()
                : { data: null },
            supabase.from("users").select("id, name, phone, status, created_at").eq("referred_by", userId),
            supabase.from("user_packages").select("*").eq("user_id", userId)
                .order("created_at", { ascending: false }).limit(20),
            supabase.from("transactions").select("*").eq("user_id", userId)
                .order("created_at", { ascending: false }).limit(20),
            buildTeam(userId)
        ]);
        for (const r of [wallet, inviter, invitees, packages, transactions]) {
            if (r.error) return handleDatabaseError(res, r.error);
        }

        // invited users are ACTIVE only after buying a package
        const invitedRows = invitees.data || [];
        let boughtSet = new Set();
        if (invitedRows.length) {
            const pk = await supabase.from("user_packages").select("user_id").in("user_id", invitedRows.map(m => m.id));
            if (pk.error) return handleDatabaseError(res, pk.error);
            boughtSet = new Set((pk.data || []).map(r => r.user_id));
        }

        const pkgRows = await attach(packages.data || [], { table: "packages", fk: "package_id", as: "packages", cols: "id, name" });

        return success(res, {
            user: {
                ...user,
                balance: Number(wallet.data?.balance || 0),
                birr_balance: Number(wallet.data?.birr_balance || 0)
            },
            invited_by: inviter.data || null,
            invited_users: invitedRows.map(m => ({ ...m, active: boughtSet.has(m.id) })),
            team: levels,
            team_size: levels.reduce((s, l) => s + l.total, 0),
            packages: pkgRows,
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

app.post("/api/admin/users/:id/balance", requireAdmin, async (req, res) => {
    try {
        const userId = cleanText(req.params.id, 100);
        const amount = Number(req.body.amount);
        const mode = cleanText(req.body.mode || "adjust", 20);
        const currency = req.body.currency === "birr" ? "birr" : "coin";
        const column = currency === "birr" ? "birr_balance" : "balance";
        const note = cleanText(req.body.note, 300);

        if (!Number.isFinite(amount) || !["adjust", "set"].includes(mode) ||
            (mode === "adjust" && amount === 0) || (mode === "set" && amount < 0)) {
            return failure(res, "Enter a valid balance adjustment.");
        }

        const { data: wallet, error: we } = await supabase.from("wallets")
            .select("*").eq("user_id", userId).maybeSingle();
        if (we) return handleDatabaseError(res, we);
        if (!wallet) return failure(res, "User wallet not found.", 404);

        const delta = mode === "set" ? money(amount - Number(wallet[column] || 0)) : money(amount);
        if (delta === 0) return success(res, { balance: Number(wallet[column]) }, "Balance unchanged.");

        const balance = await adjustBalance(userId, delta, "admin_adjustment",
            note || "Administrator adjustment", currency);
        await notifyUser(userId, "Balance updated",
            `An administrator ${delta > 0 ? "added" : "removed"} ${Math.abs(delta)} ${currency === "birr" ? "birr" : "coins"}.`);
        await logAudit("ADMIN_BALANCE_ADJUSTED", { user_id: userId, currency, mode, delta, balance_after: balance, note });
        return success(res, { balance }, "User balance updated.");
    } catch (error) {
        return sendError(res, error, "Could not update user balance.");
    }
});

// ---------------- packages ----------------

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
    try {
        const { data, error } = await supabase.from("user_packages").select("*")
            .order("created_at", { ascending: false }).limit(500);
        if (error) return handleDatabaseError(res, error);
        let rows = await attach(data || [], { table: "users", fk: "user_id", as: "users", cols: "id, name, phone" });
        rows = await attach(rows, { table: "packages", fk: "package_id", as: "packages", cols: "id, name" });
        return success(res, { purchases: rows });
    } catch (error) {
        return sendError(res, error, "Could not load purchases.");
    }
});

// ---------------- referrals ----------------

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
        await setSetting("referral_rates", rates);
        await logAudit("ADMIN_REFERRAL_RATES_UPDATED", rates);
        return success(res, { rates }, "Commission rates saved.");
    } catch (error) {
        return sendError(res, error, "Could not save rates.");
    }
});

// ---------------- rewards ----------------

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

        const canAuto = type === "new_member_reward" || type === "upgrade_reward";

        const { data, error } = await supabase.from("reward_configs").upsert({
            type, amount: money(amount),
            active: req.body.active !== false,
            auto_approve: canAuto ? Boolean(req.body.auto_approve) : false,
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
    try {
        const status = cleanText(req.query.status, 20);
        let q = supabase.from("reward_requests").select("*")
            .order("created_at", { ascending: false }).limit(500);
        if (status) q = q.eq("status", status);
        const { data, error } = await q;
        if (error) return handleDatabaseError(res, error);
        const rows = await attach(data || [], { table: "users", fk: "user_id", as: "users", cols: "id, name, phone" });
        return success(res, { requests: rows });
    } catch (error) {
        return sendError(res, error, "Could not load reward requests.");
    }
});

app.post("/api/admin/reward-requests/:id/review", requireAdmin, async (req, res) => {
    try {
        const id = cleanText(req.params.id, 100);
        const approved = req.body.approved !== undefined
            ? Boolean(req.body.approved)
            : String(req.body.status || "").toLowerCase() === "approved";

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
                await supabase.from("reward_requests")
                    .update({ status: "pending", reviewed_at: null }).eq("id", id);
                return handleDatabaseError(res, rewardError);
            }
            if (amount > 0) {
                try {
                    await adjustWallet(request.user_id, amount, "reward",
                        `${request.type.replaceAll("_", " ")} reward`);
                } catch (walletError) {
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

// ---------------- notifications ----------------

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

// ---------------- settings ----------------

const EDITABLE_SETTINGS = [
    "support_telegram", "support_channel", "support_whatsapp", "join_recommendation",
    "starting_coins", "referral_rates", "min_p2p_buy"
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
            if (["support_telegram", "support_channel", "support_whatsapp"].includes(row.key)) {
                const v = String(row.value || "");
                if (v && !/^https:\/\//i.test(v)) return failure(res, "Links must start with https://");
            }
            if (row.key === "starting_coins" && !(Number(row.value) >= 0)) {
                return failure(res, "Starting coins must be zero or greater.");
            }
            if (row.key === "min_p2p_buy" && !(Number(row.value) >= 0)) {
                return failure(res, "Minimum P2P purchase must be zero or greater.");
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

// ---------------- finance (admin) ----------------

app.get("/api/admin/finance", requireAdmin, async (req, res) => {
    try {
        const status = cleanText(req.query.status, 20);
        let dq = supabase.from("deposit_requests").select("*").order("created_at", { ascending: false }).limit(300);
        let wq = supabase.from("withdraw_requests").select("*").order("created_at", { ascending: false }).limit(300);
        if (status) { dq = dq.eq("status", status); wq = wq.eq("status", status); }

        const [dRes, wRes, accounts, settings, p2p] = await Promise.all([
            dq, wq, getPaymentAccounts(), getFinanceSettings(), getP2PSettings()
        ]);
        for (const r of [dRes, wRes]) if (r.error) return handleDatabaseError(res, r.error);

        const deposits = await attach(dRes.data || [], { table: "users", fk: "user_id", as: "users", cols: "id, name, phone" });
        const withdrawals = await attach(wRes.data || [], { table: "users", fk: "user_id", as: "users", cols: "id, name, phone" });
        return success(res, { deposits, withdrawals, accounts, settings, rate: p2p.refPrice });
    } catch (error) {
        return sendError(res, error, "Could not load finance data.");
    }
});

app.put("/api/admin/finance/settings", requireAdmin, async (req, res) => {
    try {
        const minDeposit = Number(req.body.minDeposit);
        const minWithdraw = Number(req.body.minWithdraw);
        const maxWithdraw = Number(req.body.maxWithdraw || 0);
        const maxWithdrawDay = Number(req.body.maxWithdrawDay || 0);
        if (![minDeposit, minWithdraw].every(v => Number.isFinite(v) && v >= 0)) {
            return failure(res, "Enter valid minimum amounts.");
        }
        if (![maxWithdraw, maxWithdrawDay].every(v => Number.isFinite(v) && v >= 0)) {
            return failure(res, "Enter valid withdrawal limits (0 = no limit).");
        }
        const accounts = (Array.isArray(req.body.accounts) ? req.body.accounts : [])
            .slice(0, 20)
            .map(a => ({
                bank: cleanText(a?.bank, 60),
                number: cleanText(a?.number, 60),
                name: cleanText(a?.name, 100)
            }))
            .filter(a => a.bank && a.number);
        if (!accounts.length) return failure(res, "Add at least one payment account.");

        await setSetting("payment_accounts", accounts);
        await setSetting("finance_settings", { minDeposit, minWithdraw, maxWithdraw, maxWithdrawDay });
        await logAudit("ADMIN_FINANCE_SETTINGS_UPDATED", { minDeposit, minWithdraw, maxWithdraw, maxWithdrawDay, accounts: accounts.length });
        return success(res, {}, "Finance settings saved.");
    } catch (error) {
        return sendError(res, error, "Could not save finance settings.");
    }
});

app.post("/api/admin/finance/deposits/:id/review", requireAdmin, async (req, res) => {
    try {
        const id = cleanText(req.params.id, 100);
        const approved = Boolean(req.body.approved);

        const { data: row, error } = await supabase.from("deposit_requests")
            .update({ status: approved ? "approved" : "rejected", reviewed_at: nowIso() })
            .eq("id", id).eq("status", "pending").select("*").maybeSingle();
        if (error) return handleDatabaseError(res, error);
        if (!row) return failure(res, "Deposit not found or already reviewed.", 404);

        if (approved) {
            try {
                await adjustBirr(row.user_id, Number(row.amount), "deposit", `Deposit via ${row.method} (ref ${row.reference})`);
            } catch (walletError) {
                await supabase.from("deposit_requests").update({ status: "pending", reviewed_at: null }).eq("id", id);
                throw walletError;
            }
        }
        await notifyUser(row.user_id, approved ? "Deposit approved" : "Deposit rejected",
            approved ? `${row.amount} birr was added to your wallet.`
                     : `Your deposit of ${row.amount} birr was rejected. Contact customer service if this is a mistake.`);
        await logAudit("ADMIN_DEPOSIT_REVIEWED", { deposit_id: id, approved });
        return success(res, {}, approved ? "Deposit approved and credited." : "Deposit rejected.");
    } catch (error) {
        return sendError(res, error, "Could not review deposit.");
    }
});

app.post("/api/admin/finance/withdrawals/:id/review", requireAdmin, async (req, res) => {
    try {
        const id = cleanText(req.params.id, 100);
        const approved = Boolean(req.body.approved);

        const { data: row, error } = await supabase.from("withdraw_requests")
            .update({ status: approved ? "approved" : "rejected", reviewed_at: nowIso() })
            .eq("id", id).eq("status", "pending").select("*").maybeSingle();
        if (error) return handleDatabaseError(res, error);
        if (!row) return failure(res, "Withdrawal not found or already reviewed.", 404);

        if (!approved) {
            try {
                await adjustBirr(row.user_id, Number(row.amount), "withdraw_refund", "Withdrawal rejected: birr returned");
            } catch (walletError) {
                await supabase.from("withdraw_requests").update({ status: "pending", reviewed_at: null }).eq("id", id);
                throw walletError;
            }
        }
        await notifyUser(row.user_id, approved ? "Withdrawal paid" : "Withdrawal rejected",
            approved ? `${row.amount} birr was sent to your ${row.method} account.`
                     : `Your withdrawal of ${row.amount} birr was rejected and the birr was returned to your wallet.`);
        await logAudit("ADMIN_WITHDRAWAL_REVIEWED", { withdrawal_id: id, approved });
        return success(res, {}, approved ? "Withdrawal marked as paid." : "Withdrawal rejected and refunded.");
    } catch (error) {
        return sendError(res, error, "Could not review withdrawal.");
    }
});

// ---------------- P2P market (admin) ----------------

app.get("/api/admin/p2p", requireAdmin, async (req, res) => {
    try {
        const status = cleanText(req.query.status, 30);
        let tq = supabase.from("p2p_trades").select("*")
            .order("created_at", { ascending: false }).limit(300);
        if (status) tq = tq.eq("status", status);

        const [tradesRes, doneRes, offersRes, settings] = await Promise.all([
            tq,
            supabase.from("p2p_trades").select("coins, birr, fee_coins").eq("status", "completed"),
            supabase.from("p2p_offers").select("*").eq("status", "open")
                .order("created_at", { ascending: false }).limit(200),
            getP2PSettings()
        ]);
        for (const r of [tradesRes, doneRes, offersRes]) {
            if (r.error) return handleDatabaseError(res, r.error);
        }

        const done = doneRes.data || [];
        const trades = await attach(
            await attach(tradesRes.data || [], { table: "users", fk: "buyer_id", as: "buyer", cols: "id, name, phone" }),
            { table: "users", fk: "seller_id", as: "seller", cols: "id, name, phone" });
        const offers = await attach(offersRes.data || [], { table: "users", fk: "user_id", as: "users", cols: "id, name, phone" });

        return success(res, {
            total_fees: money(done.reduce((s, t) => s + Number(t.fee_coins || 0), 0)),
            total_volume: money(done.reduce((s, t) => s + Number(t.coins || 0), 0)),
            total_trades: done.length,
            open_offers: offers.length,
            settings,
            offers,
            trades
        });
    } catch (error) {
        return sendError(res, error, "Could not load the P2P market.");
    }
});

app.put("/api/admin/p2p/settings", requireAdmin, async (req, res) => {
    try {
        const fee = Number(req.body.fee);
        const refPrice = Number(req.body.refPrice);
        const minPrice = Number(req.body.minPrice);
        const maxPrice = Number(req.body.maxPrice);

        if (![fee, refPrice, minPrice, maxPrice].every(Number.isFinite)) {
            return failure(res, "Enter valid numbers for all settings.");
        }
        if (fee < 0 || fee > 20) return failure(res, "Fee must be between 0 and 20 percent.");
        if (minPrice <= 0 || maxPrice <= minPrice) return failure(res, "Max price must be higher than min price.");
        if (refPrice < minPrice || refPrice > maxPrice) return failure(res, "Reference price must be between min and max.");

        await setSetting("p2p_settings", { fee, refPrice, minPrice, maxPrice });
        await logAudit("ADMIN_P2P_SETTINGS_UPDATED", { fee, refPrice, minPrice, maxPrice });
        return success(res, {}, "Market settings saved.");
    } catch (error) {
        return sendError(res, error, "Could not save market settings.");
    }
});

// Admin can cancel any open offer (locked coins / birr go back to the owner).
app.post("/api/admin/p2p/offers/:id/cancel", requireAdmin, async (req, res) => {
    try {
        const offer = await refundOffer(cleanText(req.params.id, 100));
        depthCache.at = 0;
        await notifyUser(offer.user_id, "Offer cancelled", "An administrator cancelled your market offer. Your locked balance was returned.");
        await logAudit("ADMIN_P2P_OFFER_CANCELLED", { offer_id: offer.id });
        return success(res, {}, "Offer cancelled and refunded.");
    } catch (error) {
        return sendError(res, error, "Could not cancel offer.");
    }
});

// ============================================================
// GAMES (admin posts links, users play with auto-filled login)
//
// Link templates may contain: {phone} {password} {name} {ref}
// Example register URL:
//   https://mygame.com/register?phone={phone}&password={password}
// {password} is a SEPARATE game password, never the real account password
// (real passwords are stored as bcrypt hashes and must never be shared).
// ============================================================

const GAME_SECRET = process.env.GAME_SECRET || JWT_SECRET;

function gamePasswordFor(userId) {
    const raw = crypto.createHmac("sha256", GAME_SECRET)
        .update("game-password:" + userId).digest("base64url").replace(/[-_]/g, "");
    return raw.slice(0, 10) + "A7";
}

function fillTemplate(template, vars) {
    return String(template || "").replace(/\{(phone|password|name|ref)\}/g,
        (_, key) => encodeURIComponent(vars[key] ?? ""));
}

function cleanGameBody(body) {
    const title = cleanText(body.title, 100);
    const playUrl = cleanText(body.play_url, 1000);
    const registerUrl = cleanText(body.register_url, 1000);
    const imageUrl = cleanText(body.image_url, 1000);
    if (!title) throw new AppError("Game title is required.");
    if (!/^https:\/\//i.test(playUrl)) throw new AppError("Game link must start with https://");
    if (registerUrl && !/^https:\/\//i.test(registerUrl)) throw new AppError("Register link must start with https://");
    if (imageUrl && !/^https:\/\//i.test(imageUrl)) throw new AppError("Image link must start with https://");
    return {
        title,
        description: cleanText(body.description, 500),
        image_url: imageUrl,
        play_url: playUrl,
        register_url: registerUrl,
        sort_order: Number.isFinite(Number(body.sort_order)) ? Math.trunc(Number(body.sort_order)) : 0,
        active: body.active !== false
    };
}

app.get("/api/games", requireUser, async (req, res) => {
    try {
        const { data, error } = await supabase.from("games").select("*")
            .eq("active", true)
            .order("sort_order", { ascending: true })
            .order("created_at", { ascending: false });
        if (error) return handleDatabaseError(res, error);

        const password = gamePasswordFor(req.user.id);
        const vars = {
            phone: req.user.phone, password,
            name: req.user.name || "", ref: req.user.referral_code || ""
        };
        return success(res, {
            credentials: { phone: req.user.phone, password },
            games: (data || []).map(g => ({
                id: g.id,
                title: g.title,
                description: g.description || "",
                image_url: g.image_url || "",
                play_url: fillTemplate(g.play_url, vars),
                register_url: fillTemplate(g.register_url || g.play_url, vars)
            }))
        });
    } catch (error) {
        return sendError(res, error, "Could not load games.");
    }
});

app.get("/api/admin/games", requireAdmin, async (req, res) => {
    const { data, error } = await supabase.from("games").select("*")
        .order("sort_order", { ascending: true }).order("created_at", { ascending: false });
    if (error) return handleDatabaseError(res, error);
    return success(res, { games: data || [] });
});

app.post("/api/admin/games", requireAdmin, async (req, res) => {
    try {
        const row = cleanGameBody(req.body);
        const { data, error } = await supabase.from("games")
            .insert({ ...row, created_at: nowIso() }).select("*").single();
        if (error) return handleDatabaseError(res, error);
        await logAudit("ADMIN_GAME_CREATED", { game_id: data.id, title: row.title });
        return success(res, { game: data }, "Game added.", 201);
    } catch (error) {
        return sendError(res, error, "Could not add game.");
    }
});

app.put("/api/admin/games/:id", requireAdmin, async (req, res) => {
    try {
        const row = cleanGameBody(req.body);
        const { data, error } = await supabase.from("games")
            .update({ ...row, updated_at: nowIso() })
            .eq("id", cleanText(req.params.id, 100)).select("*").maybeSingle();
        if (error) return handleDatabaseError(res, error);
        if (!data) return failure(res, "Game not found.", 404);
        await logAudit("ADMIN_GAME_UPDATED", { game_id: data.id });
        return success(res, { game: data }, "Game updated.");
    } catch (error) {
        return sendError(res, error, "Could not update game.");
    }
});

app.delete("/api/admin/games/:id", requireAdmin, async (req, res) => {
    const id = cleanText(req.params.id, 100);
    const { error } = await supabase.from("games").delete().eq("id", id);
    if (error) return handleDatabaseError(res, error);
    await logAudit("ADMIN_GAME_DELETED", { game_id: id });
    return success(res, {}, "Game deleted.");
});

// ============================================================
// DAILY TRADING REWARDS (P2P volume gifts, admin adjustable)
//
// Example tiers: sell 100000 coins in a day -> 10000 coins gift,
//                buy  100000 coins in a day -> 10000 coins gift.
// The "day" follows Ethiopian time (UTC+3). Each tier is paid once per user,
// per side, per day. Reaching several tiers pays every tier reached.
// To limit abuse (two accounts trading back and forth), a user must have
// traded with at least `minCounterparties` different people that day.
// ============================================================

const DEFAULT_TRADE_REWARDS = {
    enabled: true,
    minCounterparties: 3,
    tiers: [
        { side: "sell", minCoins: 100000, reward: 10000, active: true },
        { side: "buy",  minCoins: 100000, reward: 10000, active: true }
    ]
};

async function getTradeRewardSettings() {
    const stored = await getSetting("trade_rewards", null);
    const s = stored && typeof stored === "object" ? stored : {};
    return {
        enabled: s.enabled !== undefined ? Boolean(s.enabled) : DEFAULT_TRADE_REWARDS.enabled,
        minCounterparties: Number.isFinite(Number(s.minCounterparties))
            ? Number(s.minCounterparties) : DEFAULT_TRADE_REWARDS.minCounterparties,
        tiers: Array.isArray(s.tiers) ? s.tiers : DEFAULT_TRADE_REWARDS.tiers
    };
}

function addisDay() {
    const key = new Date(Date.now() + 3 * 3600 * 1000).toISOString().slice(0, 10);
    return { key, startIso: new Date(key + "T00:00:00+03:00").toISOString() };
}

async function dailyVolume(userId, side, startIso) {
    const mine = side === "sell" ? "seller_id" : "buyer_id";
    const other = side === "sell" ? "buyer_id" : "seller_id";
    const { data, error } = await supabase.from("p2p_trades")
        .select(`coins, ${other}`)
        .eq(mine, userId).eq("status", "completed")
        .gte("created_at", startIso).limit(5000);
    if (error) throw error;
    const rows = data || [];
    return {
        volume: money(rows.reduce((s, t) => s + Number(t.coins || 0), 0)),
        partners: new Set(rows.map(t => t[other])).size
    };
}

async function processTradeRewards(userId, side) {
    const cfg = await getTradeRewardSettings();
    if (!cfg.enabled) return;
    const tiers = cfg.tiers
        .filter(t => t.side === side && t.active !== false && Number(t.reward) > 0 && Number(t.minCoins) > 0)
        .sort((a, b) => Number(a.minCoins) - Number(b.minCoins));
    if (!tiers.length) return;

    const day = addisDay();
    const { volume, partners } = await dailyVolume(userId, side, day.startIso);
    if (partners < cfg.minCounterparties) return;

    for (const tier of tiers) {
        const minCoins = Number(tier.minCoins), reward = money(tier.reward);
        if (volume < minCoins) continue;

        // the unique key (user, side, day, tier) makes double payment impossible
        const { data: claim, error } = await supabase.from("trade_reward_claims").insert({
            user_id: userId, side, day: day.key, min_coins: minCoins,
            volume, reward, created_at: nowIso()
        }).select("id").maybeSingle();
        if (error) {
            if (error.code === "23505") continue; // already paid today
            throw error;
        }
        try {
            await adjustWallet(userId, reward, "trade_reward",
                `Daily ${side} reward: ${minCoins} coins traded`);
        } catch (walletError) {
            await supabase.from("trade_reward_claims").delete().eq("id", claim.id);
            throw walletError;
        }
        await notifyUser(userId, "Trading reward",
            `You ${side === "sell" ? "sold" : "bought"} ${volume} coins today and received a ${reward} coin reward!`);
    }
}

// user: today's progress
app.get("/api/p2p/reward-progress", requireUser, async (req, res) => {
    try {
        const cfg = await getTradeRewardSettings();
        const day = addisDay();
        const [sell, buy, claims] = await Promise.all([
            dailyVolume(req.user.id, "sell", day.startIso),
            dailyVolume(req.user.id, "buy", day.startIso),
            supabase.from("trade_reward_claims").select("side, min_coins")
                .eq("user_id", req.user.id).eq("day", day.key)
        ]);
        if (claims.error) return handleDatabaseError(res, claims.error);
        const claimed = new Set((claims.data || []).map(c => `${c.side}:${Number(c.min_coins)}`));
        return success(res, {
            enabled: cfg.enabled,
            min_counterparties: cfg.minCounterparties,
            volume: { sell: sell.volume, buy: buy.volume },
            partners: { sell: sell.partners, buy: buy.partners },
            tiers: cfg.tiers.filter(t => t.active !== false).map(t => ({
                side: t.side, minCoins: Number(t.minCoins), reward: Number(t.reward),
                claimed: claimed.has(`${t.side}:${Number(t.minCoins)}`)
            }))
        });
    } catch (error) {
        return sendError(res, error, "Could not load reward progress.");
    }
});

// admin: read + edit tiers
app.get("/api/admin/trade-rewards", requireAdmin, async (req, res) => {
    try {
        const cfg = await getTradeRewardSettings();
        const { data, error } = await supabase.from("trade_reward_claims").select("*")
            .order("created_at", { ascending: false }).limit(100);
        if (error) return handleDatabaseError(res, error);
        const claims = await attach(data || [], { table: "users", fk: "user_id", as: "users", cols: "id, name, phone" });
        return success(res, { settings: cfg, claims });
    } catch (error) {
        return sendError(res, error, "Could not load trading rewards.");
    }
});

app.put("/api/admin/trade-rewards", requireAdmin, async (req, res) => {
    try {
        const minCounterparties = Number(req.body.minCounterparties);
        if (!Number.isFinite(minCounterparties) || minCounterparties < 0 || minCounterparties > 50) {
            return failure(res, "Minimum different trading partners must be 0-50.");
        }
        const tiers = (Array.isArray(req.body.tiers) ? req.body.tiers : []).slice(0, 20).map(t => ({
            side: t?.side === "buy" ? "buy" : "sell",
            minCoins: Number(t?.minCoins),
            reward: Number(t?.reward),
            active: t?.active !== false
        }));
        for (const t of tiers) {
            if (!Number.isFinite(t.minCoins) || t.minCoins <= 0 || !Number.isFinite(t.reward) || t.reward < 0) {
                return failure(res, "Every tier needs a volume above 0 and a reward of 0 or more.");
            }
        }
        const settings = { enabled: req.body.enabled !== false, minCounterparties, tiers };
        await setSetting("trade_rewards", settings);
        await logAudit("ADMIN_TRADE_REWARDS_UPDATED", settings);
        return success(res, { settings }, "Trading rewards saved.");
    } catch (error) {
        return sendError(res, error, "Could not save trading rewards.");
    }
});

// ------------------------------------------------------------
// API NOT FOUND, FRONTEND FALLBACK, ERROR HANDLER
// ------------------------------------------------------------

app.use("/api", (req, res) => failure(res, "API endpoint not found.", 404));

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
            console.error("-> Run the SQL file (trade-market-p2p-finance.sql) in Supabase, then restart.");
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