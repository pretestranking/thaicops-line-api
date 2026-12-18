import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import multer from 'multer';
import { registerFirebaseSyncRoutes } from './firebaseSync.js';

const app = express();
const PORT = process.env.PORT || 3000;
// เปิด CORS เพื่อให้หน้าเว็บเรียก API ข้ามโดเมนได้โดยไม่ติดบล็อกเบราว์เซอร์
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Vary', 'Origin');
  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }
  next();
});

const LINE_CHANNEL_SECRET = process.env.LINE_CHANNEL_SECRET || '';
const LINE_CHANNEL_ACCESS_TOKEN = process.env.LINE_CHANNEL_ACCESS_TOKEN || '';
const ADMIN_LINE_USER_ID = process.env.ADMIN_LINE_USER_ID || '';

// ตั้งค่าบัญชี Admin ผ่าน Environment Variable บน Render (มีค่าเริ่มต้นสำรองสำหรับทดสอบ)
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'police2026';
const ADMIN_DISPLAY_NAME = process.env.ADMIN_DISPLAY_NAME || 'ผู้ดูแลระบบกลาง (Admin)';
const TOKEN_SECRET =
  process.env.ADMIN_TOKEN_SECRET ||
  crypto.createHash('sha256').update(`${ADMIN_USERNAME}:${ADMIN_PASSWORD}:${LINE_CHANNEL_SECRET || 'thaicops'}`).digest('hex');

const TMP_DIR = '/tmp';
const LINKS_FILE_PATH = path.join(TMP_DIR, 'thaicops_line_links.json');
const SLIPS_DIR = path.join(TMP_DIR, 'thaicops_slips');

if (!fs.existsSync(SLIPS_DIR)) {
  fs.mkdirSync(SLIPS_DIR, { recursive: true });
}

// เก็บรายการผูก Exam Code <-> LINE User ID
const examCodeToLineUser = new Map();

function loadLinksFromDisk() {
  try {
    if (fs.existsSync(LINKS_FILE_PATH)) {
      const raw = JSON.parse(fs.readFileSync(LINKS_FILE_PATH, 'utf8'));
      if (raw && typeof raw === 'object') {
        for (const [code, userId] of Object.entries(raw)) {
          if (code && userId) {
            examCodeToLineUser.set(String(code).trim().toUpperCase(), String(userId).trim());
          }
        }
      }
    }
  } catch (err) {
    console.warn('Could not load saved links:', err.message);
  }
}

function saveLinksToDisk() {
  try {
    const obj = Object.fromEntries(examCodeToLineUser.entries());
    fs.writeFileSync(LINKS_FILE_PATH, JSON.stringify(obj, null, 2), 'utf8');
  } catch (err) {
    console.warn('Could not save links to disk:', err.message);
  }
}

loadLinksFromDisk();

// Token helper แบบ Stateless HMAC-SHA256 (อายุ 24 ชั่วโมง)
function signAdminToken(username) {
  const payload = {
    sub: username,
    role: 'admin',
    exp: Date.now() + 24 * 60 * 60 * 1000
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyAdminToken(token) {
  try {
    if (!token || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts;
    const expectedSig = crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest('base64url');

    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }

    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!payload || payload.role !== 'admin' || !payload.exp || Date.now() > payload.exp) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function requireAdminAuth(req, res, next) {
  const authHeader = String(req.headers.authorization || '');
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const verified = verifyAdminToken(token);
  if (!verified) {
    return res.status(401).json({ ok: false, error: 'Unauthorized: กรุณาเข้าสู่ระบบ Admin ใหม่' });
  }
  req.adminUser = verified;
  next();
}

// ตั้งค่า multer สำหรับรับรูปสลิป
const slipStorage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, SLIPS_DIR),
  filename: (_req, file, cb) => {
    const extMap = {
      'image/jpeg': '.jpg',
      'image/jpg': '.jpg',
      'image/png': '.png',
      'image/webp': '.webp',
      'image/gif': '.gif'
    };
    const ext = extMap[file.mimetype] || path.extname(file.originalname || '').toLowerCase() || '.jpg';
    cb(null, `slip_${Date.now()}_${crypto.randomBytes(4).toString('hex')}${ext}`);
  }
});

const uploadSlip = multer({
  storage: slipStorage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (/^image\/(jpeg|jpg|png|webp|gif)$/i.test(file.mimetype)) {
      return cb(null, true);
    }
    cb(new Error('อนุญาตเฉพาะไฟล์รูปภาพ (JPG, PNG, WEBP, GIF)'));
  }
});



// เสิร์ฟไฟล์สลิปที่อัปโหลด
app.use('/uploads/slips', express.static(SLIPS_DIR));

// เก็บ rawBody เพื่อใช้ตรวจ X-Line-Signature ของ LINE Webhook ให้แม่นยำ
app.use(
  express.json({
    limit: '5mb',
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    }
  })
);

// ลงทะเบียนเส้นทางซิงค์ข้อมูลกับ Cloud Firestore
registerFirebaseSyncRoutes(app, { requireAdminAuth });

function verifyLineSignature(req, res, next) {
  if (!LINE_CHANNEL_SECRET) {
    return res.status(500).send('Missing LINE_CHANNEL_SECRET');
  }
  const signature = req.headers['x-line-signature'];
  if (!signature || !req.rawBody) {
    return res.status(401).send('Missing signature');
  }

  const expectedHash = crypto
    .createHmac('sha256', LINE_CHANNEL_SECRET)
    .update(req.rawBody)
    .digest('base64');

  const sigBuf = Buffer.from(String(signature));
  const expBuf = Buffer.from(expectedHash);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return res.status(401).send('Invalid signature');
  }

  next();
}

async function pushLineMessage(toUserId, messages) {
  if (!LINE_CHANNEL_ACCESS_TOKEN || !toUserId) {
    return { sent: false, reason: 'Missing token or userId' };
  }

  const resp = await fetch('https://api.line.me/v2/bot/message/push', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${LINE_CHANNEL_ACCESS_TOKEN}`
    },
    body: JSON.stringify({
      to: toUserId,
      messages
    })
  });

  if (!resp.ok) {
    const errText = await resp.text();
    console.error('LINE Push error:', resp.status, errText);
    return { sent: false, reason: errText };
  }

  return { sent: true };
}

// ตรวจสุขภาพระบบ
app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'ThaiCops LINE API',
    hasSecret: Boolean(LINE_CHANNEL_SECRET),
    hasToken: Boolean(LINE_CHANNEL_ACCESS_TOKEN),
    hasAdminId: Boolean(ADMIN_LINE_USER_ID),
    linkedExamCodes: examCodeToLineUser.size
  });
});

// ล็อกอินฝั่ง Admin และออก Token
app.post('/api/admin/login', (req, res) => {
  const username = String(req.body?.username || '').trim();
  const password = String(req.body?.password || '');

  if (username !== ADMIN_USERNAME || password !== ADMIN_PASSWORD) {
    return res.status(401).json({ ok: false, error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  }

  const token = signAdminToken(username);
  res.json({
    ok: true,
    token,
    user: {
      role: 'admin',
      username,
      displayName: ADMIN_DISPLAY_NAME
    }
  });
});

// ตรวจว่า Exam Code ผูกกับ LINE User ID แล้วหรือยัง
app.get('/api/line/link-status', (req, res) => {
  const examCode = String(req.query.examCode || '').trim().toUpperCase();
  if (!examCode) {
    return res.status(400).json({ ok: false, error: 'Missing examCode' });
  }
  const linked = examCodeToLineUser.has(examCode);
  res.json({
    ok: true,
    examCode,
    linked
  });
});

// อัปโหลดรูปสลิปโอนเงินเพื่อรับ HTTPS URL สำหรับส่งเข้า LINE แอดมิน
app.post('/api/payments/upload-slip', (req, res) => {
  uploadSlip.single('slip')(req, res, (err) => {
    if (err) {
      return res.status(400).json({ ok: false, error: err.message || 'อัปโหลดสลิปไม่สำเร็จ' });
    }
    if (!req.file) {
      return res.status(400).json({ ok: false, error: 'ไม่พบไฟล์รูปภาพสลิป' });
    }
    const proto = String(req.headers['x-forwarded-proto'] || req.protocol || 'https').split(',')[0].trim();
    const host = req.get('host');
    const slipUrl = `${proto}://${host}/uploads/slips/${req.file.filename}`;
    res.json({
      ok: true,
      slipUrl,
      filename: req.file.filename
    });
  });
});

// 1) รับแจ้งโอนเงินจากหน้าเว็บ แล้วส่งแจ้งเตือนเข้า LINE ของ Admin ทันที
app.post('/api/payments/orders', async (req, res) => {
  try {
    const {
      orderNo,
      fullName,
      phone,
      lineId,
      planName,
      amount,
      transferTime,
      slipUrl
    } = req.body || {};

    if (!orderNo || !fullName) {
      return res.status(400).json({ ok: false, error: 'Missing orderNo or fullName' });
    }

    const messages = [
      {
        type: 'text',
        text:
          `🔔 แจ้งโอนเงินสมัครสมาชิกใหม่\n` +
          `เลขที่: ${orderNo}\n` +
          `ชื่อ: ${fullName}\n` +
          `โทร: ${phone || '-'} | LINE: ${lineId || '-'}\n` +
          `แพ็กเกจ: ${planName || '-'} (${amount ?? 0} บาท)\n` +
          `เวลาโอน: ${transferTime || '-'}`
      }
    ];

    if (slipUrl && /^https:\/\//i.test(slipUrl)) {
      messages.push({
        type: 'image',
        originalContentUrl: slipUrl,
        previewImageUrl: slipUrl
      });
    }

    const pushResult = await pushLineMessage(ADMIN_LINE_USER_ID, messages);

    res.json({
      ok: true,
      orderNo,
      slipUrl: slipUrl || '',
      lineNotified: pushResult.sent,
      reason: pushResult.reason || null
    });
  } catch (err) {
    console.error('POST /api/payments/orders error:', err);
    res.status(500).json({ ok: false, error: 'Failed to notify admin' });
  }
});

// 2) Admin กดอนุมัติ แล้วส่งรหัสสอบเข้า LINE ผู้เข้าสอบ (ต้องมี Admin Bearer Token)
app.post('/api/admin/payments/:orderNo/approve', requireAdminAuth, async (req, res) => {
  try {
    const { orderNo } = req.params;
    const { fullName, examCode, planName, targetLineUserId } = req.body || {};
    const normalizedCode = String(examCode || '').trim().toUpperCase();

    const rawTarget = String(targetLineUserId || '').trim();
    const validTargetUserId = /^U[0-9a-f]{32}$/i.test(rawTarget) ? rawTarget : '';
    const resolvedUserId =
      validTargetUserId ||
      (normalizedCode ? examCodeToLineUser.get(normalizedCode) || '' : '');

    let lineSent = false;
    let reason = null;

    if (resolvedUserId) {
      const pushResult = await pushLineMessage(resolvedUserId, [
        {
          type: 'text',
          text:
            `✅ อนุมัติสิทธิ์เข้าสอบเรียบร้อยแล้ว\n` +
            `เลขที่คำขอ: ${orderNo}\n` +
            `คุณ: ${fullName || 'ผู้เข้าสอบ'}\n` +
            `แพ็กเกจ: ${planName || '-'}\n` +
            `รหัสการสอบ (Exam Code): ${normalizedCode || '-'}\n\n` +
            `นำรหัสนี้ไปกรอกเข้าสู่สนามสอบได้ทันทีครับ`
        }
      ]);
      lineSent = pushResult.sent;
      reason = pushResult.reason || null;
    } else {
      reason = 'ยังไม่ได้ผูก LINE User ID กับรหัสสอบนี้';
    }

    res.json({
      ok: true,
      orderNo,
      examCode: normalizedCode,
      lineSent,
      hasTargetUserId: Boolean(resolvedUserId),
      reason
    });
  } catch (err) {
    console.error('POST /api/admin/payments/:orderNo/approve error:', err);
    res.status(500).json({ ok: false, error: 'Failed to send exam code' });
  }
});

// 3) Webhook รับข้อความและอีเวนต์จาก LINE OA
app.post('/api/line/webhook', verifyLineSignature, async (req, res) => {
  try {
    const events = Array.isArray(req.body?.events) ? req.body.events : [];

    for (const event of events) {
      const userId = event.source?.userId;
      if (!userId) continue;

      if (event.type === 'follow') {
        await pushLineMessage(userId, [
          {
            type: 'text',
            text:
              `ยินดีต้อนรับสู่ระบบสอบนายสิบตำรวจสายปราบปรามครับ\n\n` +
              `• หากมีรหัสสอบแล้ว พิมพ์: ผูกบัญชี SUP2026-XXXX เพื่อรับแจ้งเตือนในแชตนี้\n` +
              `• หากต้องการวิธีใช้งาน พิมพ์: ขอรหัสสอบ`
          }
        ]);
        continue;
      }

      if (event.type === 'message' && event.message?.type === 'text') {
        const text = String(event.message.text || '').trim();

        if (/^ผูกบัญชี/i.test(text)) {
          const examCode = text.replace(/^ผูกบัญชี/i, '').trim().toUpperCase();
          if (examCode) {
            examCodeToLineUser.set(examCode, userId);
            saveLinksToDisk();
            await pushLineMessage(userId, [
              {
                type: 'text',
                text: `✅ ผูกบัญชี LINE กับรหัสสอบ ${examCode} เรียบร้อยแล้วครับ เมื่อแอดมินอนุมัติหรืออัปเดต ระบบจะส่งข้อมูลเข้าแชตนี้ทันที`
              }
            ]);
          } else {
            await pushLineMessage(userId, [
              {
                type: 'text',
                text: 'กรุณาพิมพ์ให้ครบตามรูปแบบ เช่น: ผูกบัญชี SUP2026-001'
              }
            ]);
          }
        } else if (text === 'ขอรหัสสอบ' || text === 'ลืมรหัสสอบ') {
          await pushLineMessage(userId, [
            {
              type: 'text',
              text:
                `หากลืมรหัสการสอบหรือต้องการผูกบัญชี LINE:\n` +
                `1. พิมพ์: ผูกบัญชี SUP2026-XXXX\n` +
                `2. หรือแจ้งชื่อ-นามสกุล และเบอร์โทรทิ้งไว้ในแชตนี้ เพื่อให้แอดมินตรวจสอบครับ`
            }
          ]);
        }
      }
    }

    res.sendStatus(200);
  } catch (err) {
    console.error('POST /api/line/webhook error:', err);
    res.sendStatus(500);
  }
});

app.listen(PORT, () => {
  console.log(`Server listening on port ${PORT}`);
});
