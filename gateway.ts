import mqtt, { MqttClient } from "mqtt";
import { createClient, SupabaseClient } from "@supabase/supabase-js";
import dotenv from "dotenv";
import * as crypto from "crypto";
import * as fs from "fs";
import * as http from "http";
import * as path from "path";

dotenv.config();

// ============================================================
// CONFIG
// ============================================================

const SUPABASE_URL = process.env.SUPABASE_URL!;
const SUPABASE_KEY = process.env.SUPABASE_KEY!;
const MQTT_BROKER = process.env.MQTT_BROKER ?? "mqtt://localhost:1883";
const MQTT_USER = process.env.MQTT_USER ?? "vmnode";
const MQTT_PASS = process.env.MQTT_PASS ?? "vmnode1234";
const GATEWAY_ZONE = process.env.GATEWAY_ZONE ?? "A";
const HTTP_PORT = Number(process.env.HTTP_PORT ?? 3009);
const KSHER_APPID = process.env.KSHER_APPID ?? "";
const KSHER_CHANNEL = process.env.KSHER_CHANNEL ?? "promptpay";
const KSHER_FEE_TYPE = process.env.KSHER_FEE_TYPE ?? "THB";
const KSHER_NATIVE_PAY_URL =
  process.env.KSHER_NATIVE_PAY_URL ??
  "https://api.mch.ksher.net/KsherPay/native_pay";
const KSHER_NOTIFY_URL = process.env.KSHER_NOTIFY_URL ?? "";
const KSHER_PRIVATE_KEY = loadKsherPrivateKey();
const POINTS_EVERY = 20;
const POINTS_RATE = 1;
const CACHE_TTL_MS = 5 * 60 * 1000;

const ZONE_MACHINES: Record<string, string[]> = {
  A: Array.from(
    { length: 15 },
    (_, i) => `VM-${String(i + 1).padStart(2, "0")}`,
  ),
  B: Array.from(
    { length: 15 },
    (_, i) => `VM-${String(i + 16).padStart(2, "0")}`,
  ),
};

// ============================================================
// LOGGER
// ============================================================

const LOG_DIR = path.join(process.env.HOME ?? "/tmp", "vending", "logs");
fs.mkdirSync(LOG_DIR, { recursive: true });
const logStream = fs.createWriteStream(path.join(LOG_DIR, "gateway.log"), {
  flags: "a",
});

function log(level: "INFO" | "WARN" | "ERROR", msg: string) {
  const line = `${new Date().toISOString()} [${level}] ${msg}`;
  console.log(line);
  logStream.write(line + "\n");
}

function errorMessage(err: unknown): string {
  if (err instanceof Error) {
    const cause = (err as Error & { cause?: unknown }).cause;
    return cause ? `${err.message}: ${String(cause)}` : err.message;
  }
  return String(err);
}

function loadKsherPrivateKey(): string {
  if (process.env.KSHER_PRIVATE_KEY_B64)
    return Buffer.from(process.env.KSHER_PRIVATE_KEY_B64, "base64").toString(
      "utf8",
    );
  if (process.env.KSHER_PRIVATE_KEY)
    return process.env.KSHER_PRIVATE_KEY.replace(/\\n/g, "\n");
  if (process.env.KSHER_PRIVATE_KEY_PATH)
    return fs.readFileSync(process.env.KSHER_PRIVATE_KEY_PATH, "utf8");
  return "";
}

// ============================================================
// TYPES
// ============================================================

interface Member {
  id: string;
  name: string;
  rfid_uid: string;
  credit: number;
  points: number;
  is_active: boolean;
  phone?: string;
  tier?: string;
}

interface PurchaseRequest {
  machine_id: string;
  uid: string;
  product_id: number;
  price: number;
  points_per_purchase?: number;
}

interface TopupRequest {
  machine_id: string;
  uid: string;
  amount: number;
}

interface BuyCardLogRequest {
  machine_id: string;
  amount: number;
  transaction_ref?: string;
}

interface QrTopupCreateRequest {
  machine_id: string;
  uid: string;
  amount: number;
}

interface RefundRequest {
  machine_id: string;
  phone: string;
  amount: number;
}

interface QrTopupOrder {
  order_ref: string;
  ksher_order_no?: string;
  machine_id: string;
  uid: string;
  member_id: string;
  name: string;
  phone?: string;
  amount: number;
  qr_data: string;
  status: "pending" | "success" | "failed";
  created_at: number;
}

interface PurchaseResult {
  success: boolean;
  message: string;
  name?: string;
  phone?: string;
  credit?: number;
  points?: number;
}

interface CacheEntry {
  data: Member;
  cached_at: number;
}

const qrTopupOrders = new Map<string, QrTopupOrder>();

// ============================================================
// LOCAL CACHE
// ============================================================

const memberCache = new Map<string, CacheEntry>();

function getCached(uid: string): Member | null {
  const entry = memberCache.get(uid);
  if (entry && Date.now() - entry.cached_at < CACHE_TTL_MS) return entry.data;
  return null;
}

function setCache(uid: string, data: Member) {
  memberCache.set(uid, { data, cached_at: Date.now() });
}

function invalidateCache(uid: string) {
  memberCache.delete(uid);
}

function roundMoney(value: number): number {
  return Math.round(value * 100) / 100;
}

function ksherValueToString(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean")
    return String(value);
  return JSON.stringify(value);
}

function ksherSignText(params: Record<string, unknown>): string {
  return Object.keys(params)
    .filter((key) => key !== "sign")
    .sort()
    .map((key) => `${key}=${ksherValueToString(params[key])}`)
    .join("");
}

function signKsher(params: Record<string, unknown>): string {
  if (!KSHER_PRIVATE_KEY) throw new Error("KSHER_PRIVATE_KEY is required");
  const signer = crypto.createSign("RSA-MD5");
  signer.update(ksherSignText(params), "utf8");
  return signer.sign(KSHER_PRIVATE_KEY, "hex");
}

function randomNonce(): string {
  return crypto.randomBytes(16).toString("hex");
}

function ksherTimestamp(): string {
  const now = new Date();
  const pad = (n: number, width = 2) => String(n).padStart(width, "0");
  return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}${pad(now.getMilliseconds(), 3)}S`;
}

// ============================================================
// SUPABASE
// ============================================================

const supabase: SupabaseClient = createClient(SUPABASE_URL, SUPABASE_KEY);

// ============================================================
// PURCHASE LOGIC
// ============================================================

async function processPurchase(req: PurchaseRequest): Promise<PurchaseResult> {
  const { machine_id, uid, product_id, price } = req;
  try {
    if (!ZONE_MACHINES[GATEWAY_ZONE]?.includes(machine_id)) {
      log("WARN", `Machine ${machine_id} not in zone ${GATEWAY_ZONE}`);
      return { success: false, message: "Machine not in zone" };
    }
    let member = null;

    if (!member) {
      const { data, error } = await supabase
        .from("members")
        .select("id, name, rfid_uid, credit, points, is_active, phone")
        .eq("rfid_uid", uid)
        .limit(1);
      const row = (data as Member[] | null)?.[0] ?? null;
      log("INFO", `DB fetch: uid=${uid} is_active=${row?.is_active} credit=${row?.credit}`); // ← เพิ่ม
      if (error || !row) {
        log("WARN", `Member not found: ${uid}`);
        return { success: false, message: "Member ID not found" };
      }
      member = row;
      setCache(uid, member);
    }
    // const { data: liveCheck } = await supabase
    //   .from("members")
    //   .select("is_active")
    //   .eq("rfid_uid", uid)
    //   .single();

    // if (!liveCheck || !liveCheck.is_active) {
    //   invalidateCache(uid);
    //   return { success: false, message: "SUSPENDED" };
    // }

    // if (member) {
    //   member.is_active = true;
    //   setCache(uid, member);
    // }

    if (!member.is_active) return { success: false, message: "SUSPENDED" };
    
    if (member.credit < price)
      return { success: false, message: "Insufficient credit" };
    const pointsEarned = req.points_per_purchase ?? POINTS_RATE;
    const newCredit = Math.round((member.credit - price) * 100) / 100;
    const newPoints = member.points + pointsEarned;
    const { data: updated, error: updateError } = await supabase
      .from("members")
      .update({
        credit: newCredit,
        points: newPoints,
        updated_at: new Date().toISOString(),
      })
      .eq("id", member.id)
      .select();
    if (updateError || !updated?.length) {
      invalidateCache(uid);
      return { success: false, message: "Update failed" };
    }
    member.credit = newCredit;
    member.points = newPoints;
    setCache(uid, member);
    await logTransaction(
      member.id,
      machine_id,
      product_id,
      price,
      member.credit + price,
      newCredit,
      pointsEarned,
    );
    log(
      "INFO",
      `✓ ${member.name} | ${machine_id} | -${price} ฿ | credit=${newCredit}`,
    );
    return {
      success: true,
      message: "Purchase successful",
      name: member.name,
      phone: member.phone,
      credit: newCredit,
      points: newPoints,
    };
  } catch (err) {
    log("ERROR", `Purchase error: ${err}`);
    invalidateCache(uid);
    return { success: false, message: "System error" };
  }
}

async function logTransaction(
  memberId: string,
  machineId: string,
  productId: number,
  amount: number,
  creditBefore: number,
  creditAfter: number,
  pointsEarned: number,
) {
  try {
    const transactionRef = `${machineId}-SALE-${Date.now()}`;
    const { error } = await supabase.from("transactions").insert({
      member_id: memberId,
      machine_id: machineId,
      product_id: null,
      amount,
      credit_before: creditBefore,
      credit_after: creditAfter,
      points_earned: pointsEarned,
      status: "play",
      transaction_ref: transactionRef,
      created_at: new Date().toISOString(),
    });
    if (error) {
      log("ERROR", `Transaction log failed: ${JSON.stringify(error)}`);
      return;
    }
    log(
      "INFO",
      `Transaction log OK: ${machineId} | ${amount} ฿ | ${transactionRef}`,
    );
  } catch (err) {
    log("ERROR", `Transaction log failed: ${err}`);
  }
}

async function logTopupTransaction(
  memberId: string,
  machineId: string,
  amount: number,
  creditBefore: number,
  creditAfter: number,
  transactionRef?: string,
) {
  try {
    const { error } = await supabase.from("transactions").insert({
      member_id: memberId,
      machine_id: machineId,
      product_id: null,
      amount,
      credit_before: creditBefore,
      credit_after: creditAfter,
      points_earned: 0,
      status: "topup",
      transaction_ref: transactionRef ?? null,
      created_at: new Date().toISOString(),
    });
    if (error) log("ERROR", `Topup transaction log failed: ${error.message}`);
  } catch (err) {
    log("ERROR", `Topup transaction log failed: ${err}`);
  }
}

async function logTopupRecord(
  memberId: string,
  machineId: string,
  amount: number,
  name: string,
  telNo?: string,
  paymentRef?: string,
  paymentMethod = "kiosk_serial",
) {
  try {
    const { error } = await supabase.from("topups").insert({
      member_id: memberId,
      name,
      tel_no: telNo ?? null,
      amount,
      payment_ref: paymentRef ?? `${machineId}-${Date.now()}`,
      payment_method: paymentMethod,
      status: "success",
      created_at: new Date().toISOString(),
    });
    if (error) log("ERROR", `Topup table log failed: ${error.message}`);
  } catch (err) {
    log("ERROR", `Topup table log failed: ${err}`);
  }
}

async function logBuyCardTransaction(
  machineId: string,
  amount: number,
  transactionRef: string,
): Promise<{ success: boolean; message: string; transactionRef: string }> {
  try {
    const machineResult = await supabase
      .from("machines")
      .upsert(
        {
          machine_id: machineId,
          zone: GATEWAY_ZONE,
          status: "online",
          last_seen: new Date().toISOString(),
        },
        { onConflict: "machine_id" },
      );
    if (machineResult.error) {
      log(
        "ERROR",
        `Buy card machine upsert failed: ${machineResult.error.message}`,
      );
      return {
        success: false,
        message: "Machine upsert failed",
        transactionRef,
      };
    }
    const { error } = await supabase.from("transactions").insert({
      member_id: null,
      machine_id: machineId,
      product_id: null,
      amount,
      credit_before: 0,
      credit_after: 0,
      points_earned: 0,
      status: "buycard",
      transaction_ref: transactionRef,
      created_at: new Date().toISOString(),
    });
    if (error) {
      log("ERROR", `Buy card transaction log failed: ${error.message}`);
      return { success: false, message: error.message, transactionRef };
    }
    return {
      success: true,
      message: "Buy card transaction logged",
      transactionRef,
    };
  } catch (err) {
    log("ERROR", `Buy card transaction log failed: ${err}`);
    return {
      success: false,
      message: "Buy card transaction log failed",
      transactionRef,
    };
  }
}

// ============================================================
// KIOSK — LOOKUP (รองรับทั้ง uid และ phone)
// ============================================================

async function handleLookup(client: MqttClient, payload: string) {
  try {
    log("INFO", `RAW lookup payload: ${payload}`);
    const data = JSON.parse(payload);
    const { machine_id, uid, action, phone } = data;
    const responseTopic = `kiosk/response/${machine_id}`;

    // ── lookup_phone: ค้นหาด้วยเบอร์โทร (สำหรับเปลี่ยนบัตร) ──
    if (action === "lookup_phone") {
      log("INFO", `Lookup by phone: ${phone} from ${machine_id}`);
      if (!phone) {
        client.publish(
          responseTopic,
          JSON.stringify({
            action: "lookup_phone",
            success: false,
            message: "Phone number required",
          }),
          { qos: 1 },
        );
        return;
      }
      const { data: rows, error } = await supabase
        .from("members")
        .select("id, name, phone, rfid_uid, credit, points, tier, is_active")
        .eq("phone", phone)
        .limit(1);
      const member = rows?.[0] ?? null;
      if (error || !member) {
        log("INFO", `Phone ${phone} not found`);
        client.publish(
          responseTopic,
          JSON.stringify({
            action: "lookup_phone",
            success: false,
            message: "ไม่พบหมายเลขโทรศัพท์สมาชิก",
          }),
          { qos: 1 },
        );
        return;
      }
      log("INFO", `Found member by phone: ${member.name} | id=${member.id}`);
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "lookup_phone",
          success: true,
          id: member.id,
          name: member.name,
          phone: member.phone,
          credit: member.credit,
          points: member.points,
          tier: member.tier,
        }),
        { qos: 1 },
      );
      return;
    }

    // ── lookup uid: ค้นหาด้วย UID บัตร (เดิม) ──
    log("INFO", `Lookup UID: ${uid} from ${machine_id}`);
    const { data: rows, error } = await supabase
      .from("members")
      .select("id, name, rfid_uid, credit, points, tier, is_active, phone")
      .eq("rfid_uid", uid)
      .limit(1);
    const member = rows?.[0] ?? null;

    if (error || !member) {
      const { data: whitelist, error: whitelistError } = await supabase
        .from("card_whitelist")
        .select("id")
        .eq("rfid_uid", uid)
        .eq("is_active", true)
        .limit(1);
      const whitelisted = !whitelistError && !!whitelist?.length;
      log("INFO", `UID ${uid} not found — new card`);
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "lookup",
          success: false,
          message: "New card",
          uid,
          whitelisted,
        }),
        { qos: 1 },
      );
      return;
    }

    log("INFO", `Found member: ${member.name}`);
    client.publish(
      responseTopic,
      JSON.stringify({
        action: "lookup",
        success: true,
        uid,
        name: member.name,
        phone: member.phone,
        credit: member.credit,
        points: member.points,
        tier: member.tier,
      }),
      { qos: 1 },
    );
  } catch (err) {
    log("ERROR", `Lookup error: ${err}`);
  }
}

// ============================================================
// KIOSK — REGISTER
// ============================================================

async function handleRegister(client: MqttClient, payload: string) {
  try {
    const data = JSON.parse(payload);
    const { machine_id, uid, name, phone } = data;
    log("INFO", `Register: ${name} | ${phone} | UID: ${uid}`);
    const responseTopic = `kiosk/response/${machine_id}`;

    const { data: existing } = await supabase
      .from("members")
      .select("id")
      .eq("rfid_uid", uid)
      .limit(1);
    if (existing && existing.length > 0) {
      log("WARN", `UID ${uid} already registered`);
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "register",
          success: false,
          message: "Card already registered",
        }),
        { qos: 1 },
      );
      return;
    }

    const { data: phoneExisting } = await supabase
      .from("members")
      .select("id")
      .eq("phone", phone)
      .limit(1);
    if (phoneExisting && phoneExisting.length > 0) {
      log("WARN", `Phone ${phone} already registered`);
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "register",
          success: false,
          message: "Phone already registered",
        }),
        { qos: 1 },
      );
      return;
    }

    const { data: newMember, error } = await supabase
      .from("members")
      .insert({
        name,
        phone,
        rfid_uid: uid,
        email: `${phone}@vendshop.local`,
        credit: 0.0,
        points: 0,
        tier: "bronze",
        is_active: true,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      })
      .select()
      .single();

    if (error || !newMember) {
      log("ERROR", `Register insert failed: ${JSON.stringify(error)}`);
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "register",
          success: false,
          message: "Database error",
        }),
        { qos: 1 },
      );
      return;
    }

    await supabase.from("member_events").insert({
      member_id: newMember.id,
      event_type: "registered",
      machine_id,
      note: `Registered via kiosk ${machine_id}`,
      created_at: new Date().toISOString(),
    });

    log("INFO", `Register OK: ${name} | ${uid} | id=${newMember.id}`);
    client.publish(
      responseTopic,
      JSON.stringify({
        action: "register",
        success: true,
        message: "Registration successful",
        name,
        uid,
      }),
      { qos: 1 },
    );
  } catch (err) {
    log("ERROR", `Register error: ${err}`);
  }
}

// ============================================================
// KIOSK — CHANGE CARD
// ============================================================

async function handleChangeCard(client: MqttClient, payload: string) {
  try {
    const data = JSON.parse(payload);
    const { machine_id, phone, new_uid } = data;
    const responseTopic = `kiosk/response/${machine_id}`;
    log("INFO", `Change card: phone=${phone} new_uid=${new_uid}`);

    const { data: rows, error: findError } = await supabase
      .from("members")
      .select("id, name, rfid_uid, is_active")
      .eq("phone", phone)
      .limit(1);
    const member = rows?.[0] ?? null;

    if (findError || !member) {
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "change_card",
          success: false,
          message: "ไม่พบสมาชิก",
        }),
        { qos: 1 },
      );
      return;
    }

    const { data: conflict } = await supabase
      .from("members")
      .select("id")
      .eq("rfid_uid", new_uid)
      .neq("id", member.id)
      .limit(1);
    if (conflict && conflict.length > 0) {
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "change_card",
          success: false,
          message: "บัตรนี้ถูกใช้งานโดยสมาชิกอื่นแล้ว",
        }),
        { qos: 1 },
      );
      return;
    }

    const oldUid = member.rfid_uid;
    if (oldUid) invalidateCache(oldUid);

    const { error: updateError } = await supabase
      .from("members")
      .update({ rfid_uid: new_uid, updated_at: new Date().toISOString() })
      .eq("id", member.id);

    if (updateError) {
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "change_card",
          success: false,
          message: "บันทึกไม่สำเร็จ",
        }),
        { qos: 1 },
      );
      return;
    }

    invalidateCache(new_uid);
    await supabase.from("member_events").insert({
      member_id: member.id,
      event_type: "change_card",
      machine_id,
      note: `Card changed: ${oldUid} → ${new_uid}`,
      created_at: new Date().toISOString(),
    });

    log("INFO", `Change card OK: ${member.name} | ${oldUid} → ${new_uid}`);
    client.publish(
      responseTopic,
      JSON.stringify({
        action: "change_card",
        success: true,
        name: member.name,
        phone,
        new_uid,
        message: "เปลี่ยนบัตรสำเร็จ",
      }),
      { qos: 1 },
    );
  } catch (err) {
    log("ERROR", `Change card error: ${err}`);
  }
}

// ============================================================
// KIOSK — TOPUP
// ============================================================

async function handleTopup(client: MqttClient, payload: string) {
  try {
    const data: TopupRequest = JSON.parse(payload);
    const { machine_id, uid } = data;
    const amount = Number(data.amount);
    const responseTopic = `kiosk/response/${machine_id}`;

    if (!machine_id || !uid || !Number.isFinite(amount) || amount <= 0) {
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "topup",
          success: false,
          message: "Invalid topup request",
        }),
        { qos: 1 },
      );
      return;
    }

    log("INFO", `Topup request: ${uid} | ${machine_id} | +${amount} ฿`);
    const { data: member, error: findError } = await supabase
      .from("members")
      .select("id, name, rfid_uid, credit, points, tier, is_active, phone")
      .eq("rfid_uid", uid)
      .limit(1)
      .single();

    if (findError || !member) {
      log("WARN", `Topup member not found: ${uid}`);
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "topup",
          success: false,
          message: "Member ID not found",
        }),
        { qos: 1 },
      );
      return;
    }
    if (!member.is_active) {
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "topup",
          success: false,
          message: "SUSPENDED",
        }),
        { qos: 1 },
      );
      return;
    }

    const creditBefore = Number(member.credit ?? 0);
    const creditAfter = roundMoney(creditBefore + amount);

    const { data: updated, error: updateError } = await supabase
      .from("members")
      .update({ credit: creditAfter, updated_at: new Date().toISOString() })
      .eq("id", member.id)
      .select("id, name, rfid_uid, credit, points, tier, is_active, phone")
      .single();

    if (updateError || !updated) {
      invalidateCache(uid);
      log("ERROR", `Topup update failed: ${JSON.stringify(updateError)}`);
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "topup",
          success: false,
          message: "Update failed",
        }),
        { qos: 1 },
      );
      return;
    }

    setCache(uid, updated as Member);
    await supabase.from("member_events").insert({
      member_id: member.id,
      event_type: "topup",
      machine_id,
      note: `Topup ${amount} via kiosk ${machine_id}; ${creditBefore} -> ${creditAfter}`,
      created_at: new Date().toISOString(),
    });
    await logTopupTransaction(
      member.id,
      machine_id,
      amount,
      creditBefore,
      creditAfter,
    );
    await logTopupRecord(
      member.id,
      machine_id,
      amount,
      member.name,
      member.phone,
    );

    log(
      "INFO",
      `Topup OK: ${member.name} | +${amount} ฿ | credit=${creditAfter}`,
    );
    client.publish(
      responseTopic,
      JSON.stringify({
        action: "topup",
        success: true,
        uid,
        name: member.name,
        amount,
        credit: creditAfter,
        points: updated.points,
        tier: updated.tier,
      }),
      { qos: 1 },
    );
  } catch (err) {
    log("ERROR", `Topup error: ${err}`);
  }
}

// ============================================================
// KIOSK — BUY CARD LOG
// ============================================================

async function handleBuyCardLog(client: MqttClient, payload: string) {
  try {
    const data: BuyCardLogRequest = JSON.parse(payload);
    const { machine_id } = data;
    const amount = Number(data.amount);
    const transactionRef =
      data.transaction_ref || `${machine_id || "UNKNOWN"}-BC-${Date.now()}`;
    const responseTopic = `kiosk/response/${machine_id}`;

    if (!machine_id || !Number.isFinite(amount) || amount <= 0) {
      log("WARN", `Invalid buy card log payload: ${payload}`);
      if (machine_id)
        client.publish(
          responseTopic,
          JSON.stringify({
            action: "buycard",
            success: false,
            transaction_ref: transactionRef,
            message: "Invalid buy card log payload",
          }),
          { qos: 1 },
        );
      return;
    }

    const result = await logBuyCardTransaction(
      machine_id,
      amount,
      transactionRef,
    );
    log(
      "INFO",
      `Buy card log: ${machine_id} | ${amount} ฿ | ${result.success ? "OK" : "FAIL"}`,
    );
    client.publish(
      responseTopic,
      JSON.stringify({
        action: "buycard",
        success: result.success,
        transaction_ref: result.transactionRef,
        amount,
        message: result.message,
      }),
      { qos: 1 },
    );
  } catch (err) {
    log("ERROR", `Buy card log error: ${err}`);
  }
}

// ============================================================
// VENDING — REFUND CREDIT
// ============================================================

async function handleRefund(client: MqttClient, payload: string) {
  let machineId = "UNKNOWN";
  try {
    const data: RefundRequest = JSON.parse(payload);
    machineId = data.machine_id;
    const phone = String(data.phone ?? "").trim();
    const amount = Number(data.amount);
    const responseTopic = `vending/refund_response/${machineId}`;

    if (!machineId || !phone || !Number.isFinite(amount) || amount <= 0) {
      log("WARN", `Invalid refund payload: ${payload}`);
      client.publish(
        responseTopic,
        JSON.stringify({ success: false, message: "Invalid refund payload" }),
        { qos: 1 },
      );
      return;
    }

    const { data: members, error: findError } = await supabase
      .from("members")
      .select("id, name, phone, rfid_uid, credit, points, is_active")
      .eq("phone", phone)
      .limit(1);
    const member = (members as Member[] | null)?.[0] ?? null;
    if (findError || !member) {
      log("WARN", `Refund member not found: phone=${phone}`);
      client.publish(
        responseTopic,
        JSON.stringify({
          success: false,
          message: "Member phone not found",
          phone,
          amount,
        }),
        { qos: 1 },
      );
      return;
    }

    const creditBefore = Number(member.credit ?? 0);
    const creditAfter = Math.round((creditBefore + amount) * 100) / 100;
    const transactionRef = `${machineId}-REFUND-${Date.now()}`;

    const { data: updated, error: updateError } = await supabase
      .from("members")
      .update({ credit: creditAfter, updated_at: new Date().toISOString() })
      .eq("id", member.id)
      .select("id, credit");

    if (updateError || !updated?.length) {
      log(
        "ERROR",
        `Refund credit update failed: ${updateError?.message ?? "No row updated"}`,
      );
      client.publish(
        responseTopic,
        JSON.stringify({
          success: false,
          message: "Refund credit update failed",
          phone,
          amount,
        }),
        { qos: 1 },
      );
      return;
    }

    const { error: txError } = await supabase.from("transactions").insert({
      member_id: member.id,
      machine_id: machineId,
      product_id: null,
      phone,
      amount,
      credit_before: creditBefore,
      credit_after: creditAfter,
      points_earned: 0,
      status: "refund",
      transaction_ref: transactionRef,
      created_at: new Date().toISOString(),
    });

    if (txError) {
      log("ERROR", `Refund transaction log failed: ${txError.message}`);
      client.publish(
        responseTopic,
        JSON.stringify({
          success: false,
          message: txError.message,
          phone,
          amount,
          credit: creditAfter,
          transaction_ref: transactionRef,
        }),
        { qos: 1 },
      );
      return;
    }

    if (member.rfid_uid) invalidateCache(member.rfid_uid);
    log(
      "INFO",
      `Refund OK: ${machineId} | ${phone} | +${amount} ฿ | credit=${creditAfter}`,
    );
    client.publish(
      responseTopic,
      JSON.stringify({
        success: true,
        message: "Refund successful",
        phone,
        amount,
        credit: creditAfter,
        transaction_ref: transactionRef,
      }),
      { qos: 1 },
    );
  } catch (err) {
    log("ERROR", `Refund error: ${err}`);
    client.publish(
      `vending/refund_response/${machineId}`,
      JSON.stringify({ success: false, message: "Refund system error" }),
      { qos: 1 },
    );
  }
}

// ============================================================
// KIOSK — QR TOPUP
// ============================================================

async function handleQrTopupCreate(client: MqttClient, payload: string) {
  let responseTopic = "kiosk/response/KIOSK-01";
  try {
    const data: QrTopupCreateRequest = JSON.parse(payload);
    const { machine_id, uid } = data;
    const amount = Number(data.amount);
    responseTopic = `kiosk/response/${machine_id}`;
    if (!machine_id || !uid || !Number.isFinite(amount) || amount <= 0) {
      client.publish(
        responseTopic,
        JSON.stringify({
          action: "topup_qr_create",
          success: false,
          message: "Invalid QR topup request",
        }),
        { qos: 1 },
      );
      return;
    }
    const order = await createKsherQrOrder(machine_id, uid, amount);
    client.publish(
      responseTopic,
      JSON.stringify({
        action: "topup_qr_create",
        success: true,
        order_ref: order.order_ref,
        amount: order.amount,
        qr_data: order.qr_data,
      }),
      { qos: 1 },
    );
  } catch (err) {
    const message = errorMessage(err);
    log("ERROR", `MQTT QR create failed: ${message}`);
    client.publish(
      responseTopic,
      JSON.stringify({ action: "topup_qr_create", success: false, message }),
      { qos: 1 },
    );
  }
}

async function createKsherQrOrder(
  machineId: string,
  uid: string,
  amount: number,
): Promise<QrTopupOrder> {
  const { data: member, error: findError } = await supabase
    .from("members")
    .select("id, name, rfid_uid, credit, points, tier, is_active, phone")
    .eq("rfid_uid", uid)
    .limit(1)
    .single();
  if (findError || !member) throw new Error("Member ID not found");
  if (!member.is_active) throw new Error("Card suspended");

  const orderRef = `${machineId}-QR-${Date.now()}`;
  const totalFee = Math.round(amount * 100);
  if (!KSHER_APPID) throw new Error("KSHER_APPID is required");
  if (!KSHER_NOTIFY_URL) throw new Error("KSHER_NOTIFY_URL is required");

  const requestParams: Record<string, string | number> = {
    appid: KSHER_APPID,
    channel: KSHER_CHANNEL,
    fee_type: KSHER_FEE_TYPE,
    mch_order_no: orderRef,
    nonce_str: randomNonce(),
    notify_url: KSHER_NOTIFY_URL,
    product: `Kiosk topup ${machineId}`,
    attach: JSON.stringify({ machine_id: machineId, uid }),
    time_stamp: ksherTimestamp(),
    total_fee: totalFee,
    version: "3.0.0",
  };
  requestParams.sign = signKsher(requestParams);

  const body = new URLSearchParams();
  for (const [key, value] of Object.entries(requestParams))
    body.set(key, String(value));

  const res = await fetch(KSHER_NATIVE_PAY_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  const text = await res.text();
  let p: any;
  try {
    p = JSON.parse(text);
  } catch {
    throw new Error(`Ksher non-JSON: HTTP ${res.status} ${text.slice(0, 160)}`);
  }
  if (!res.ok || Number(p.code) !== 0 || p.data?.result !== "SUCCESS")
    throw new Error(
      `Ksher failed: HTTP ${res.status} code=${p.code} msg=${p.msg ?? ""}`,
    );

  const qrData = String(p.data?.code_url ?? p.data?.PaymentCode ?? "");
  if (qrData.length < 20) throw new Error("Ksher response has no QR data");

  const order: QrTopupOrder = {
    order_ref: orderRef,
    ksher_order_no: p.data?.ksher_order_no,
    machine_id: machineId,
    uid,
    member_id: member.id,
    name: member.name,
    phone: member.phone,
    amount,
    qr_data: qrData,
    status: "pending",
    created_at: Date.now(),
  };
  qrTopupOrders.set(orderRef, order);
  log(
    "INFO",
    `QR topup order created: ${orderRef} | ${member.name} | ${amount} ฿`,
  );
  return order;
}

async function applyQrTopupOrder(
  client: MqttClient,
  order: QrTopupOrder,
  paymentRef: string,
) {
  const responseTopic = `kiosk/response/${order.machine_id}`;
  if (order.status === "success") {
    log("WARN", `QR webhook duplicate: ${order.order_ref}`);
    return;
  }

  const { data: member, error: findError } = await supabase
    .from("members")
    .select("id, name, rfid_uid, credit, points, tier, is_active, phone")
    .eq("id", order.member_id)
    .single();
  if (findError || !member || !member.is_active) {
    order.status = "failed";
    client.publish(
      responseTopic,
      JSON.stringify({
        action: "topup_qr",
        success: false,
        order_ref: order.order_ref,
        message: "Member not active",
      }),
      { qos: 1 },
    );
    return;
  }

  const creditBefore = Number(member.credit ?? 0);
  const creditAfter = roundMoney(creditBefore + order.amount);
  const { data: updated, error: updateError } = await supabase
    .from("members")
    .update({ credit: creditAfter, updated_at: new Date().toISOString() })
    .eq("id", order.member_id)
    .select("id, name, rfid_uid, credit, points, tier, is_active, phone")
    .single();

  if (updateError || !updated) {
    order.status = "failed";
    client.publish(
      responseTopic,
      JSON.stringify({
        action: "topup_qr",
        success: false,
        order_ref: order.order_ref,
        message: "Update failed",
      }),
      { qos: 1 },
    );
    return;
  }

  order.status = "success";
  setCache(order.uid, updated as Member);
  await supabase
    .from("member_events")
    .insert({
      member_id: order.member_id,
      event_type: "topup",
      machine_id: order.machine_id,
      note: `QR topup ${order.amount}; ${creditBefore} -> ${creditAfter}; ${paymentRef}`,
      created_at: new Date().toISOString(),
    });
  await logTopupTransaction(
    order.member_id,
    order.machine_id,
    order.amount,
    creditBefore,
    creditAfter,
    order.order_ref,
  );
  await logTopupRecord(
    order.member_id,
    order.machine_id,
    order.amount,
    order.name,
    order.phone,
    paymentRef || order.order_ref,
    "ksher_qr",
  );

  log(
    "INFO",
    `QR topup OK: ${order.order_ref} | ${order.name} | +${order.amount} ฿ | credit=${creditAfter}`,
  );
  client.publish(
    responseTopic,
    JSON.stringify({
      action: "topup_qr",
      success: true,
      order_ref: order.order_ref,
      uid: order.uid,
      name: order.name,
      amount: order.amount,
      credit: creditAfter,
      points: updated.points,
      tier: updated.tier,
    }),
    { qos: 1 },
  );
}

function readRequestBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk.toString();
      if (body.length > 1024 * 1024) {
        req.destroy();
        reject(new Error("Request body too large"));
      }
    });
    req.on("end", () => resolve(body));
    req.on("error", reject);
  });
}

function extractWebhookOrderRef(payload: Record<string, any>): string {
  const data =
    payload.data && typeof payload.data === "object" ? payload.data : {};
  const nd = data.data && typeof data.data === "object" ? data.data : {};
  return String(
    nd.mch_order_no ??
      nd.order_no ??
      nd.order_ref ??
      data.mch_order_no ??
      data.order_no ??
      data.order_ref ??
      payload.mch_order_no ??
      payload.merchant_order_id ??
      payload.order_ref ??
      payload.order_no ??
      payload.out_trade_no ??
      payload.transaction_ref ??
      payload.reference ??
      payload.mqtt_order ??
      "",
  );
}

function isWebhookPaid(payload: Record<string, any>): boolean {
  const data =
    payload.data && typeof payload.data === "object" ? payload.data : {};
  const nd = data.data && typeof data.data === "object" ? data.data : {};
  const rawStatus = String(
    nd.result ??
      data.result ??
      payload.status ??
      payload.result ??
      payload.trade_status ??
      payload.payment_status ??
      "",
  ).toLowerCase();
  const rawCode = String(
    nd.code ??
      data.code ??
      payload.code ??
      payload.result_code ??
      payload.status_code ??
      "",
  ).toLowerCase();
  return (
    ["success", "paid", "complete", "completed", "ok"].includes(rawStatus) ||
    ["success", "0", "ok"].includes(rawCode) ||
    payload.success === true
  );
}

function startHttpServer(client: MqttClient) {
  const server = http.createServer(async (req, res) => {
    try {
      const requestUrl = new URL(
        req.url ?? "/",
        `http://${req.headers.host ?? "localhost"}`,
      );
      if (req.method === "GET" && requestUrl.pathname === "/health") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ success: true, service: "vending-gateway" }));
        return;
      }
      if (req.method === "GET" && requestUrl.pathname === "/kiosk/qr/create") {
        const machineId = requestUrl.searchParams.get("machine_id") ?? "";
        const uid = requestUrl.searchParams.get("uid") ?? "";
        const amount = Number(requestUrl.searchParams.get("amount") ?? "0");
        if (!machineId || !uid || !Number.isFinite(amount) || amount <= 0) {
          res.writeHead(400, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              success: false,
              message: "Invalid QR topup request",
            }),
          );
          return;
        }
        try {
          const order = await createKsherQrOrder(machineId, uid, amount);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              success: true,
              order_ref: order.order_ref,
              amount: order.amount,
              qr_data: order.qr_data,
            }),
          );
        } catch (err) {
          const message = errorMessage(err);
          log("ERROR", `QR create failed: ${message}`);
          res.writeHead(502, { "content-type": "application/json" });
          res.end(JSON.stringify({ success: false, message }));
        }
        return;
      }
      if (
        (req.method === "POST" || req.method === "GET") &&
        requestUrl.pathname === "/ksher/webhook"
      ) {
        let payload: Record<string, any> = Object.fromEntries(
          requestUrl.searchParams.entries(),
        );
        if (req.method === "POST") {
          const body = await readRequestBody(req);
          if (body.trim().length > 0) {
            try {
              payload = JSON.parse(body);
            } catch {
              payload = Object.fromEntries(new URLSearchParams(body).entries());
            }
          }
        }
        const orderRef = extractWebhookOrderRef(payload);
        const order = qrTopupOrders.get(orderRef);
        if (!order) {
          log(
            "WARN",
            `Ksher webhook unknown order: ${orderRef || JSON.stringify(payload)}`,
          );
          res.writeHead(404, { "content-type": "application/json" });
          res.end(JSON.stringify({ result: "FAIL", msg: "Order not found" }));
          return;
        }
        if (isWebhookPaid(payload)) {
          const data =
            payload.data && typeof payload.data === "object"
              ? payload.data
              : {};
          const nd =
            data.data && typeof data.data === "object" ? data.data : {};
          const paymentRef = String(
            nd.ksher_order_no ??
              nd.channel_order_no ??
              data.ksher_order_no ??
              data.channel_order_no ??
              payload.ksher_order_no ??
              payload.payment_ref ??
              payload.channel_order_no ??
              orderRef,
          );
          await applyQrTopupOrder(client, order, paymentRef);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ result: "SUCCESS", msg: "OK" }));
        } else {
          log("WARN", `Ksher webhook not paid: ${orderRef}`);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ result: "SUCCESS", msg: "OK" }));
        }
        return;
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ success: false, message: "Not found" }));
    } catch (err) {
      log("ERROR", `HTTP server error: ${err}`);
      res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ success: false, message: "Server error" }));
    }
  });
  server.listen(HTTP_PORT, () =>
    log("INFO", `HTTP server listening on port ${HTTP_PORT}`),
  );
}

// ============================================================
// MQTT
// ============================================================

function startGateway() {
  log("INFO", `Starting VendShop Gateway — Zone ${GATEWAY_ZONE}`);
  log("INFO", `Broker: ${MQTT_BROKER} | User: ${MQTT_USER}`);

  const client: MqttClient = mqtt.connect(MQTT_BROKER, {
    clientId: `gateway-${GATEWAY_ZONE}-${Date.now()}`,
    username: MQTT_USER,
    password: MQTT_PASS,
    clean: true,
    reconnectPeriod: 3000,
    connectTimeout: 10000,
  });

  client.on("connect", () => {
    log("INFO", "MQTT connected to EMQX");
    // Vending
    client.subscribe("vending/request", { qos: 1 });
    client.subscribe("vending/status/#", { qos: 0 });
    client.subscribe("vending/ping", { qos: 0 });
    client.subscribe("vending/card_linked", { qos: 1 });
    client.subscribe("vending/link_card_denied", { qos: 1 });
    client.subscribe("vending/link_card_result", { qos: 1 });
    client.subscribe("vending/refund", { qos: 1 });
    // Kiosk
    client.subscribe("kiosk/lookup", { qos: 1 });
    client.subscribe("kiosk/register", { qos: 1 });
    client.subscribe("kiosk/topup", { qos: 1 });
    client.subscribe("kiosk/buycard", { qos: 1 });
    client.subscribe("kiosk/qr/create", { qos: 1 });
    client.subscribe("kiosk/whitelist", { qos: 1 });
    log("INFO", "Subscribed to all topics");
  });

  client.on("disconnect", () => log("WARN", "MQTT disconnected"));
  client.on("reconnect", () => log("INFO", "MQTT reconnecting..."));
  client.on("error", (err) => log("ERROR", `MQTT error: ${err.message}`));

  startHttpServer(client);

  client.on("message", async (topic: string, payload: Buffer) => {
    const msg = payload.toString();

    // ── Vending ──────────────────────────────────────────────
    if (topic === "vending/request") {
      try {
        const req: PurchaseRequest = JSON.parse(msg);
        const result = await processPurchase(req);
        client.publish(
          `vending/response/${req.machine_id}`,
          JSON.stringify(result),
          { qos: 1 },
        );
      } catch (err) {
        log("ERROR", `Request parse error: ${err}`);
      }
      return;
    }

    if (topic === "vending/refund") {
      await handleRefund(client, msg);
      return;
    }

    if (topic.startsWith("vending/status/")) {
      const machineId = topic.split("/")[2];
      try {
        const data = JSON.parse(msg);
        log(
          "INFO",
          `Heartbeat ${machineId} | RSSI=${data.rssi}dBm | IP=${data.ip}`,
        );
        const result = await supabase
          .from("machines")
          .upsert(
            {
              machine_id: machineId,
              status: data.status ?? "online",
              ip: data.ip,
              rssi: data.rssi,
              card_link_enabled: data.card_link ?? true,
              last_seen: new Date().toISOString(),
            },
            { onConflict: "machine_id" },
          );
        if (result.error)
          log(
            "ERROR",
            `Machines upsert error: ${JSON.stringify(result.error)}`,
          );
        else log("INFO", `Machines upsert OK: ${machineId}`);
      } catch (err) {
        log("ERROR", `Status error: ${err}`);
      }
      return;
    }

    if (topic === "vending/ping") {
      try {
        const data = JSON.parse(msg);
        const machineId = data.machine_id ?? "unknown";
        client.publish(
          "vending/pong",
          JSON.stringify({
            machine_id: machineId,
            ts: Date.now(),
            status: "ok",
            zone: GATEWAY_ZONE,
          }),
          { qos: 0 },
        );
        if (machineId && machineId !== "unknown") {
          const result = await supabase
            .from("machines")
            .upsert(
              {
                machine_id: machineId,
                status: "online",
                last_seen: new Date().toISOString(),
              },
              { onConflict: "machine_id" },
            );
          if (result.error)
            log(
              "ERROR",
              `Ping machine upsert error: ${JSON.stringify(result.error)}`,
            );
          else log("INFO", `Ping machine upsert OK: ${machineId}`);
        }
        log("INFO", `Ping from ${machineId} → pong sent`);
      } catch (err) {
        log("ERROR", `Ping handler error: ${err}`);
      }
      return;
    }

    if (topic === "vending/card_linked") {
      try {
        const data = JSON.parse(msg);
        const { machine_id, member_id, uid } = data;
        log("INFO", `Card linked: ${uid} → member ${member_id}`);
        const { data: whitelist, error: wlError } = await supabase
          .from("card_whitelist")
          .select("id, rfid_uid, is_active")
          .eq("rfid_uid", uid)
          .eq("is_active", true)
          .limit(1);
        if (wlError || !whitelist || whitelist.length === 0) {
          log("WARN", `UID ${uid} not in whitelist — rejected`);
          client.publish(
            "vending/link_card_result",
            JSON.stringify({
              machine_id,
              member_id,
              success: false,
              message: "ID Card Error",
            }),
            { qos: 1 },
          );
          await supabase
            .channel(`card-status-${member_id}`)
            .send({
              type: "broadcast",
              event: "card_status",
              payload: {
                success: false,
                message: "ID Card Error — บัตรนี้ไม่ได้รับอนุญาต",
              },
            });
          return;
        }
        const { data: existing } = await supabase
          .from("members")
          .select("id, name")
          .eq("rfid_uid", uid)
          .neq("id", member_id)
          .limit(1);
        if (existing && existing.length > 0) {
          client.publish(
            "vending/link_card_result",
            JSON.stringify({
              machine_id,
              member_id,
              success: false,
              message: "บัตรนี้ถูกใช้งานแล้ว",
            }),
            { qos: 1 },
          );
          await supabase
            .channel(`card-status-${member_id}`)
            .send({
              type: "broadcast",
              event: "card_status",
              payload: { success: false, message: "บัตรนี้ถูกใช้งานแล้ว" },
            });
          return;
        }
        const { data: oldMember } = await supabase
          .from("members")
          .select("rfid_uid")
          .eq("id", member_id)
          .single();
        const oldUid = oldMember?.rfid_uid;
        const { error } = await supabase
          .from("members")
          .update({ rfid_uid: uid, updated_at: new Date().toISOString() })
          .eq("id", member_id);
        if (error) {
          client.publish(
            "vending/link_card_result",
            JSON.stringify({
              machine_id,
              member_id,
              success: false,
              message: "บันทึกไม่สำเร็จ",
            }),
            { qos: 1 },
          );
          return;
        }
        if (oldUid) invalidateCache(oldUid);
        invalidateCache(uid);
        log("INFO", `Card linked OK: ${uid} → ${member_id}`);
        client.publish(
          "vending/link_card_result",
          JSON.stringify({
            machine_id,
            member_id,
            success: true,
            uid,
            message: "ผูกบัตรสำเร็จ",
          }),
          { qos: 1 },
        );
        await supabase
          .channel(`card-status-${member_id}`)
          .send({
            type: "broadcast",
            event: "card_status",
            payload: { success: true, uid, message: "ผูกบัตรสำเร็จ" },
          });
      } catch (err) {
        log("ERROR", `Card linked error: ${err}`);
      }
      return;
    }

    if (topic === "vending/link_card_denied") {
      try {
        const data = JSON.parse(msg);
        const { member_id, message } = data;
        log("WARN", `Card link denied by machine: ${message}`);
        await supabase
          .channel(`card-status-${member_id}`)
          .send({
            type: "broadcast",
            event: "card_status",
            payload: {
              success: false,
              message: "เครื่องนี้ไม่รองรับการผูกบัตร",
            },
          });
      } catch (err) {
        log("ERROR", `Card link denied error: ${err}`);
      }
      return;
    }

    // ── Kiosk ─────────────────────────────────────────────────
    if (topic === "kiosk/lookup") {
      await handleLookup(client, msg);
      return;
    }

    if (topic === "kiosk/register") {
      try {
        const parsed = JSON.parse(msg);
        if (parsed.action === "change_card")
          await handleChangeCard(client, msg);
        else await handleRegister(client, msg);
      } catch (err) {
        log("ERROR", `Register parse error: ${err}`);
      }
      return;
    }

    if (topic === "kiosk/topup") {
      await handleTopup(client, msg);
      return;
    }
    if (topic === "kiosk/buycard") {
      await handleBuyCardLog(client, msg);
      return;
    }
    if (topic === "kiosk/qr/create") {
      await handleQrTopupCreate(client, msg);
      return;
    }

    if (topic === "kiosk/whitelist") {
      try {
        const data = JSON.parse(msg);
        const { machine_id, uid, action } = data;
        const responseTopic = `kiosk/response/${machine_id}`;

        // whitelist_check — เช็คว่าบัตรอยู่ใน whitelist ไหม (ไม่ insert)
        if (action === "whitelist_check") {
          log("INFO", `Whitelist check: ${uid} from ${machine_id}`);
          const { data: whitelist, error } = await supabase
            .from("card_whitelist")
            .select("id")
            .eq("rfid_uid", uid)
            .eq("is_active", true)
            .limit(1);
          if (error || !whitelist || whitelist.length === 0) {
            client.publish(
              responseTopic,
              JSON.stringify({
                action: "whitelist_check",
                success: false,
                uid,
                message: "ไม่มีบัตรหมายเลขนี้อยู่ในระบบ",
              }),
              { qos: 1 },
            );
          } else {
            client.publish(
              responseTopic,
              JSON.stringify({ action: "whitelist_check", success: true, uid }),
              { qos: 1 },
            );
          }
          return;
        }

        // whitelist add — เพิ่มบัตรใหม่ (เดิม)
        log("INFO", `Whitelist add: ${uid} from ${machine_id}`);
        const { data: existing } = await supabase
          .from("card_whitelist")
          .select("id")
          .eq("rfid_uid", uid)
          .limit(1);
        if (existing && existing.length > 0) {
          log("WARN", `UID ${uid} already in whitelist`);
          client.publish(
            responseTopic,
            JSON.stringify({
              action: "whitelist",
              success: false,
              message: "Card already in whitelist",
            }),
            { qos: 1 },
          );
          return;
        }
        const { error } = await supabase
          .from("card_whitelist")
          .insert({
            rfid_uid: uid,
            note: `Added via kiosk ${machine_id}`,
            is_active: true,
            created_at: new Date().toISOString(),
          });
        if (error) {
          log("ERROR", `Whitelist insert failed: ${error.message}`);
          client.publish(
            responseTopic,
            JSON.stringify({
              action: "whitelist",
              success: false,
              message: "Database error",
            }),
            { qos: 1 },
          );
          return;
        }
        log("INFO", `Whitelist OK: ${uid}`);
        client.publish(
          responseTopic,
          JSON.stringify({
            action: "whitelist",
            success: true,
            uid,
            message: "Card added to whitelist",
          }),
          { qos: 1 },
        );
      } catch (err) {
        log("ERROR", `Whitelist error: ${err}`);
      }
      return;
    }
  });
}

// ============================================================
// START
// ============================================================

startGateway();

const MACHINE_OFFLINE_AFTER_MS = 75 * 1000;
const MACHINE_OFFLINE_CHECK_MS = 15 * 1000;

setInterval(async () => {
  const staleBefore = new Date(
    Date.now() - MACHINE_OFFLINE_AFTER_MS,
  ).toISOString();
  const { error } = await supabase
    .from("machines")
    .update({ status: "offline" })
    .eq("status", "online")
    .lt("last_seen", staleBefore);
  if (error) log("ERROR", `Auto offline update failed: ${error.message}`);
  else log("INFO", "Auto offline check done");
}, MACHINE_OFFLINE_CHECK_MS);
