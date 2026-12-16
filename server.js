import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

const app = express();
const PORT = process.env.PORT || 3000;

const LINE_CHANNEL_SECRET = process.env.LINE_CHANNEL_SECRET || '';
const LINE_CHANNEL_ACCESS_TOKEN = process.env.LINE_CHANNEL_ACCESS_TOKEN || '';
const ADMIN_LINE_USER_ID = process.env.ADMIN_LINE_USER_ID || '';

// ที่เก็บไฟล์ชั่วคราวบน Render (/tmp เขียนได้และไม่ติดสิทธิ์)
const LINKS_FILE_PATH = path.join('/tmp', 'thaicops_line_links.json');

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

// เปิด CORS เพื่อให้หน้าเว็บเรียก API ข้ามโดเมนได้โดยไม่ติดบล็อกเบราว์เซอร์
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(204);
  }
  next();
});

// เก็บ rawBody เพื่อใช้ตรวจ X-Line-Signature ของ LINE Webhook ให้แม่นยำ
app.use(
  express.json({
    limit: '5mb',
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    }
  })
);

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
      lineNotified: pushResult.sent,
      reason: pushResult.reason || null
    });
  } catch (err) {
    console.error('POST /api/payments/orders error:', err);
    res.status(500).json({ ok: false, error: 'Failed to notify admin' });
  }
});

// 2) Admin กดอนุมัติ แล้วส่งรหัสสอบเข้า LINE ผู้เข้าสอบ
app.post('/api/admin/payments/:orderNo/approve', async (req, res) => {
  try {
    const { orderNo } = req.params;
    const { fullName, examCode, planName, targetLineUserId } = req.body || {};
    const normalizedCode = String(examCode || '').trim().toUpperCase();

    const resolvedUserId =
      String(targetLineUserId || '').trim() ||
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
