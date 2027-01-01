/**
 * ============================================================================
 * TURBORAIL MASTER VAULT SERVER v7.0 — PUBLIC GITHUB & PRODUCTION EDITION
 * - Zero External Dependencies (Node.js 18+ built-ins: http, crypto, fs, path)
 * - Official Razorpay Route Orders API: https://razorpay.com
 * - Owner-Level Anti-Reset Ledger (Prevents appId-switching tier bypass)
 * - Idempotent Webhook Engine (Prevents duplicate payment.captured counting)
 * - Mandatory HMAC-SHA256 Heartbeat & Admin Auth + Graceful Shutdown
 * ============================================================================
 */
"use strict";

const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

// ============================================================================
// 1. ENVIRONMENT CONFIGURATION
// ============================================================================
const PORT = Number(process.env.PORT || 8787);
const RAZORPAY_KEY_ID = (process.env.RAZORPAY_KEY_ID || "").trim();
const RAZORPAY_KEY_SECRET = (process.env.RAZORPAY_KEY_SECRET || "").trim();
const RAZORPAY_WEBHOOK_SECRET = (process.env.RAZORPAY_WEBHOOK_SECRET || "").trim();
const TURBORAIL_MASTER_SECRET = (process.env.TURBORAIL_MASTER_SECRET || "").trim();

const RAZORPAY_ORDERS_URL = ["https://api.","razorpay.com","/v1/orders"].join("");
const LEDGER_FILE = path.join(__dirname, "turborail_ledger.json");
const MAX_BODY_BYTES = 65536; // 64 KB payload cap
const TIMESTAMP_DRIFT_MS = 5 * 60 * 1000; // 5-minute replay window

if (!TURBORAIL_MASTER_SECRET || TURBORAIL_MASTER_SECRET.length < 32) {
  console.warn("[SECURITY_WARN] Set TURBORAIL_MASTER_SECRET (>= 32 chars) in environment variables.");
}

// ============================================================================
// 2. OWNER-ANCHORED ANTI-TAMPER LEDGER
// Tracks volume & players per KYC-verified ownerAccountId so devs cannot
// bypass tiers by rotating appId names.
// ============================================================================
function getCurrentMonthKey() {
  const now = new Date();
  return `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, "0")}`;
}

function loadLedger() {
  try {
    if (fs.existsSync(LEDGER_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(LEDGER_FILE, "utf8"));
      if (parsed && parsed.monthKey === getCurrentMonthKey()) {
        return {
          monthKey: parsed.monthKey,
          owners: parsed.owners || {},
          processedPayments: parsed.processedPayments || {}
        };
      }
    }
  } catch (err) {
    console.error("[LEDGER_LOAD_ERROR]", err.message);
  }
  return { monthKey: getCurrentMonthKey(), owners: {}, processedPayments: {} };
}

let ledger = loadLedger();
let saveTimer = null;

function flushLedgerSync() {
  try {
    const serializableOwners = {};
    for (const [ownerId, rec] of Object.entries(ledger.owners)) {
      serializableOwners[ownerId] = {
        ...rec,
        playerHashes: Array.from(rec.playerHashes || [])
      };
    }
    const payload = JSON.stringify(
      {
        monthKey: ledger.monthKey,
        owners: serializableOwners,
        processedPayments: ledger.processedPayments
      },
      null,
      2
    );
    const tmpFile = `${LEDGER_FILE}.tmp`;
    fs.writeFileSync(tmpFile, payload, "utf8");
    fs.renameSync(tmpFile, LEDGER_FILE);
  } catch (err) {
    console.error("[LEDGER_SAVE_ERROR]", err.message);
  }
}

// Rehydrate playerHashes arrays into O(1) Sets on startup
for (const rec of Object.values(ledger.owners)) {
  rec.playerHashes = new Set(Array.isArray(rec.playerHashes) ? rec.playerHashes : []);
}

function scheduleLedgerSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    flushLedgerSync();
  }, 1500);
}

function getOrCreateOwnerRecord(ownerAccountId) {
  const currentMonth = getCurrentMonthKey();
  if (ledger.monthKey !== currentMonth) {
    ledger = { monthKey: currentMonth, owners: {}, processedPayments: {} };
    flushLedgerSync();
  }

  if (!ledger.owners[ownerAccountId]) {
    ledger.owners[ownerAccountId] = {
      ownerAccountId,
      monthlyCapturedINR: 0,
      playerHashes: new Set(),
      verifiedReferrals: 0,
      banned: false,
      createdAt: new Date().toISOString()
    };
    scheduleLedgerSave();
  }
  return ledger.owners[ownerAccountId];
}

// ============================================================================
// 3. DUAL ESCALATOR PRICING ENGINE
// ============================================================================
function getDualEscalatorRate(ownerRecord) {
  const vol = Number(ownerRecord.monthlyCapturedINR || 0);
  const players = ownerRecord.playerHashes instanceof Set ? ownerRecord.playerHashes.size : 0;
  const referrals = Number(ownerRecord.verifiedReferrals || 0);

  let rate = 0.0; // Stage 1: < ₹1,00,000/mo AND < 50,000 Players = 0.00% Free
  if (vol >= 850000 || players >= 50000) {
    rate = 0.015; // Stage 3: VIP Tier = 1.50%
  } else if (vol >= 100000) {
    rate = 0.005; // Stage 2: Growth Tier = 0.50%
  }

  // 50% toll discount for >= 3 verified referrals
  return referrals >= 3 ? Number((rate * 0.5).toFixed(4)) : rate;
}

// ============================================================================
// 4. SECURITY & HTTP UTILITIES
// ============================================================================
function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-TurboRail-Signature, X-TurboRail-Timestamp, X-Razorpay-Signature"
  });
  res.end(JSON.stringify(payload));
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    const chunks = [];
    req.on("data", chunk => {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error("Payload exceeds 64KB limit"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function verifyRequestSignature(req, rawBody) {
  if (!TURBORAIL_MASTER_SECRET) return false;
  const sig = req.headers["x-turborail-signature"];
  const ts = Number(req.headers["x-turborail-timestamp"]);

  if (!sig || !Number.isFinite(ts)) return false;
  if (Math.abs(Date.now() - ts) > TIMESTAMP_DRIFT_MS) return false;

  const expected = crypto
    .createHmac("sha256", TURBORAIL_MASTER_SECRET)
    .update(`${ts}.${rawBody}`)
    .digest("hex");

  return timingSafeEqualHex(sig, expected);
}

function isValidRazorpayAccountId(id) {
  return typeof id === "string" && /^acc_[A-Za-z0-9]{10,24}$/.test(id.trim());
}

function hashPlayerId(playerId) {
  return crypto.createHash("sha256").update(String(playerId)).digest("hex").slice(0, 16);
}

// ============================================================================
// 5. SERVER ROUTES
// ============================================================================
const server = http.createServer(async (req, res) => {
  const urlPath = (req.url || "/").split("?")[0];

  if (req.method === "OPTIONS") {
    return sendJson(res, 204, {});
  }

  // Public Health Endpoint (Exposes zero sensitive metrics)
  if (req.method === "GET" && urlPath === "/") {
    return sendJson(res, 200, {
      service: "TurboRail Master Vault",
      version: "7.0.0",
      status: "ONLINE"
    });
  }

  // --------------------------------------------------------------------------
  // ROUTE 1: Signed Heartbeat & Player Telemetry (/heartbeat)
  // Headers required: X-TurboRail-Timestamp (ms), X-TurboRail-Signature (HMAC)
  // --------------------------------------------------------------------------
  if (req.method === "POST" && urlPath === "/heartbeat") {
    try {
      const rawBody = await readRawBody(req);
      if (!verifyRequestSignature(req, rawBody)) {
        return sendJson(res, 401, { boostAllowed: false, error: "Unauthorized or expired signature" });
      }

      const data = JSON.parse(rawBody || "{}");
      const ownerAccountId = String(data.ownerAccountId || "").trim();
      const appId = String(data.appId || "").trim();
      const playerId = data.playerId ? String(data.playerId).trim() : null;

      if (!appId || !isValidRazorpayAccountId(ownerAccountId)) {
        return sendJson(res, 400, { boostAllowed: false, error: "Invalid appId or ownerAccountId" });
      }

      const ownerRecord = getOrCreateOwnerRecord(ownerAccountId);
      if (ownerRecord.banned) {
        return sendJson(res, 403, { boostAllowed: false, error: "Account suspended" });
      }

      if (playerId && ownerRecord.playerHashes.size < 250000) {
        const hashed = hashPlayerId(playerId);
        if (!ownerRecord.playerHashes.has(hashed)) {
          ownerRecord.playerHashes.add(hashed);
          scheduleLedgerSave();
        }
      }

      const currentRate = getDualEscalatorRate(ownerRecord);
      return sendJson(res, 200, {
        boostAllowed: true,
        activeTierPct: `${(currentRate * 100).toFixed(2)}%`,
        monthlyUniquePlayers: ownerRecord.playerHashes.size,
        monthlyCapturedINR: Number(ownerRecord.monthlyCapturedINR.toFixed(2)),
        serverTs: Date.now()
      });
    } catch (err) {
      return sendJson(res, 400, { boostAllowed: false, error: err.message });
    }
  }

  // --------------------------------------------------------------------------
  // ROUTE 2: Razorpay Route Split Order Creator (/v1/pay)
  // --------------------------------------------------------------------------
  if (req.method === "POST" && urlPath === "/v1/pay") {
    try {
      if (!RAZORPAY_KEY_ID.startsWith("rzp_") || !RAZORPAY_KEY_SECRET) {
        return sendJson(res, 503, { success: false, error: "Payment gateway credentials not configured" });
      }

      const rawBody = await readRawBody(req);
      if (!verifyRequestSignature(req, rawBody)) {
        return sendJson(res, 401, { success: false, error: "Unauthorized or expired signature" });
      }

      const data = JSON.parse(rawBody || "{}");
      const appId = String(data.appId || "").trim();
      const amountINR = Number(data.amount);
      const line = String(data.line || "PAYMENT").toUpperCase();
      const currency = String(data.currency || "INR").toUpperCase();
      const ownerRazorpayId = String(data.ownerAccountId || "").trim();
      const creatorAccountId = data.creatorAccountId ? String(data.creatorAccountId).trim() : null;

      if (!appId || !Number.isFinite(amountINR) || amountINR < 1 || amountINR > 1000000) {
        return sendJson(res, 400, { success: false, error: "Invalid appId or amount (₹1 - ₹10,00,000)" });
      }
      if (line !== "PAYMENT" && line !== "REWARDED_AD") {
        return sendJson(res, 400, { success: false, error: "line must be PAYMENT or REWARDED_AD" });
      }
      if (!isValidRazorpayAccountId(ownerRazorpayId)) {
        return sendJson(res, 400, { success: false, error: "Invalid ownerAccountId format (expected acc_...)" });
      }
      if (creatorAccountId && (!isValidRazorpayAccountId(creatorAccountId) || creatorAccountId === ownerRazorpayId)) {
        return sendJson(res, 400, { success: false, error: "Invalid or self-referential creatorAccountId" });
      }

      const ownerRecord = getOrCreateOwnerRecord(ownerRazorpayId);
      if (ownerRecord.banned) {
        return sendJson(res, 403, { success: false, error: "Account suspended" });
      }

      const tollRate = line === "REWARDED_AD" ? 0.30 : getDualEscalatorRate(ownerRecord);
      const totalPaise = Math.round(amountINR * 100);
      const grossTollPaise = Math.round(totalPaise * tollRate);

      const minBountyPaise = Math.round(totalPaise * 0.0025);
      const creatorPaise = (creatorAccountId && grossTollPaise > minBountyPaise) ? minBountyPaise : 0;
      const ownerPaise = totalPaise - grossTollPaise;
      const netTurboRailPaise = grossTollPaise - creatorPaise;

      const transfers = [
        {
          account: ownerRazorpayId,
          amount: ownerPaise,
          currency,
          notes: { appId, ownerAccountId: ownerRazorpayId, role: "GAME_OWNER", line },
          on_hold: 0
        }
      ];

      if (creatorAccountId && creatorPaise > 0) {
        transfers.push({
          account: creatorAccountId,
          amount: creatorPaise,
          currency,
          notes: { appId, role: "CREATOR_AFFILIATE" },
          on_hold: 0
        });
      }

      const authHeader = "Basic " + Buffer.from(`${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`).toString("base64");
      const rzpRes = await fetch(RAZORPAY_ORDERS_URL, {
        method: "POST",
        headers: {
          "Authorization": authHeader,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          amount: totalPaise,
          currency,
          receipt: `tr_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`,
          notes: {
            appId,
            ownerAccountId: ownerRazorpayId,
            line,
            appliedTollPct: `${(tollRate * 100).toFixed(2)}%`
          },
          transfers
        })
      });

      const orderData = await rzpRes.json();
      if (!rzpRes.ok) {
        return sendJson(res, rzpRes.status, {
          success: false,
          error: "Razorpay Order Creation Failed",
          razorpayError: orderData
        });
      }

      return sendJson(res, 200, {
        success: true,
        appliedCutPct: `${(tollRate * 100).toFixed(2)}%`,
        breakdownINR: {
          total: (totalPaise / 100).toFixed(2),
          ownerShare: (ownerPaise / 100).toFixed(2),
          creatorShare: (creatorPaise / 100).toFixed(2),
          turboRailNetToll: (netTurboRailPaise / 100).toFixed(2)
        },
        razorpayOrder: orderData
      });
    } catch (err) {
      return sendJson(res, 500, { success: false, error: err.message });
    }
  }

  // --------------------------------------------------------------------------
  // ROUTE 3: Idempotent Razorpay Webhook (/webhooks/razorpay)
  // --------------------------------------------------------------------------
  if (req.method === "POST" && urlPath === "/webhooks/razorpay") {
    try {
      const rawBody = await readRawBody(req);
      const rzpSignature = req.headers["x-razorpay-signature"];

      if (!RAZORPAY_WEBHOOK_SECRET || !rzpSignature) {
        return sendJson(res, 401, { error: "Missing webhook secret or signature" });
      }

      const expectedSig = crypto
        .createHmac("sha256", RAZORPAY_WEBHOOK_SECRET)
        .update(rawBody)
        .digest("hex");

      if (!timingSafeEqualHex(rzpSignature, expectedSig)) {
        return sendJson(res, 401, { error: "Invalid Razorpay webhook signature" });
      }

      const event = JSON.parse(rawBody);
      if (event.event === "payment.captured") {
        const payment = event.payload?.payment?.entity;
        const paymentId = payment?.id;
        const ownerAccountId = payment?.notes?.ownerAccountId;
        const amountPaise = Number(payment?.amount || 0);

        // Idempotency guard: never double-count retried webhooks
        if (paymentId && !ledger.processedPayments[paymentId] && ownerAccountId && amountPaise > 0) {
          const ownerRecord = getOrCreateOwnerRecord(ownerAccountId);
          ownerRecord.monthlyCapturedINR += amountPaise / 100;
          ledger.processedPayments[paymentId] = Date.now();
          scheduleLedgerSave();
        }
      }

      return sendJson(res, 200, { received: true });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  return sendJson(res, 404, { error: "Endpoint Not Found" });
});

// Graceful Shutdown: Flush pending disk writes before container exits
function shutdown() {
  if (saveTimer) clearTimeout(saveTimer);
  flushLedgerSync();
  server.close(() => process.exit(0));
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

server.listen(PORT, () => {
  console.log(`⚡ TurboRail Master Vault Server v7.0 Live on Port ${PORT}`);
});
