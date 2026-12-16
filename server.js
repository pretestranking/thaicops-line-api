import express from 'express';
import crypto from 'crypto';

const app = express();
const PORT = process.env.PORT || 3000;

const LINE_CHANNEL_SECRET = process.env.LINE_CHANNEL_SECRET || '';
const LINE_CHANNEL_ACCESS_TOKEN = process.env.LINE_CHANNEL_ACCESS_TOKEN || '';
const ADMIN_LINE_USER_ID = process.env.ADMIN_LINE_USER_ID || '';

// เก็บ rawBody เพื่อใช้ตรวจ X-Line-Signature ของ LINE Webhook ให้แม่นยำ
app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    }
  })
);

function verifyLineSignature(req, res, next) {
  if (!LINE_CHANNEL_SECRET) return res.status(500).send('Missing LINE_CHANNEL_SECRET');
  const signature = req.headers['x-line-signature'];
  if (!signature || !req.rawBody) return res.status(401).send('Missing signature');

  const expectedHash = crypto
    .createHmac('sha256', LINE_CHANNEL_SECRET)
    .update(req.rawBody)
    .digest('base64');

  if (signature !== expectedHash) {
    return res.status(401).send('Invalid signature');
  }
  next();
}

async function pushLineMessage(toUserId, messages) {
  if (!LINE_CHANNEL_ACCESS_TOKEN || !toUserId) return;
  const resp = await fetch('https://api.line.me/v2/bot/message/push', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${LINE_CHANNEL_ACCESS_TOKEN}`
    },
    body: JSON.stringify({ to: toUserId, messages })
  });
  if (!resp.ok) {
    const errText = await resp.text();
    console.error('LINE Push error:', resp.status, errText);
  }
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'ThaiCops LINE API', hasAdminId: Boolean(ADMIN_LINE_USER_ID) });
});

// รับแจ้งโอนเงินจากหน้าเว็บ แล้วส่งแจ้งเตือนเข้า LINE ของ Admin ทันที
app.post('/api/payments/orders', async (req, res) => {
  try {
    const { orderNo, fullName, phone, lineId, planName, amount, transferTime, slipUrl } = req.body || {};
    const messages = [
      {
        type: 'text',
        text:
          `🔔 แจ้งโอนเงินสมัครสมาชิกใหม่\n` +
          `เลขที่: ${orderNo || '-'}\n` +
          `ชื่อ: ${fullName || '-'}\n` +
          `โทร: ${phone || '-'} | LINE: ${lineId || '-'}\n` +
          `แพ็กเกจ: ${planName || '-'} (${amount || 0} บาท)\n` +
          `เวลาโอน: ${transferTime || '-'}`
      }
    ];
    if (slipUrl && /^https:\/\//i.test(slipUrl)) {
      messages.push({ type: 'image', originalContentUrl: slipUrl, previewImageUrl: slipUrl });
    }
    await pushLineMessage(ADMIN_LINE_USER_ID, messages);
    res.json({ ok: true, orderNo });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false, error: 'Failed to notify admin' });
  }
});

// Admin กดอนุมัติ แล้วส่งรหัสสอบเข้า LINE ผู้เข้าสอบ
app.post('/api/admin/payments/:orderNo/approve', async (req, res) => {
  try {
    const { orderNo } = req.params;
    const { fullName, examCode, planName, targetLineUserId } = req.body || {};
    if (targetLineUserId) {
      await pushLineMessage(targetLineUserId, [
        {
          type: 'text',
          text:
            `✅ อนุมัติสิทธิ์เข้าสอบเรียบร้อยแล้ว\n` +
            `เลขที่คำขอ: ${orderNo}\n` +
            `คุณ: ${fullName || 'ผู้เข้าสอบ'}\n` +
            `แพ็กเกจ: ${planName || '-'}\n` +
            `รหัสการสอบ (Exam Code): ${examCode || '-'}`
        }
      ]);
    }
    res.json({ ok: true, orderNo, examCode });
  } catch (err) {
    console.error(err);
    res.status(500).json({ ok: false, error: 'Failed to send exam code' });
  }
});

// Webhook รับข้อความจาก LINE OA
app.post('/api/line/webhook', verifyLineSignature, async (req, res) => {
  try {
    const events = req.body.events || [];
    for (const event of events) {
      if (event.type === 'message' && event.message.type === 'text') {
        const userId = event.source?.userId;
        const text = (event.message.text || '').trim();

        if (text.startsWith('ผูกบัญชี')) {
          const examCode = text.replace('ผูกบัญชี', '').trim().toUpperCase();
          await pushLineMessage(userId, [
            { type: 'text', text: `รับคำสั่งผูกบัญชี LINE กับรหัส ${examCode} เรียบร้อยแล้วครับ (User ID: ${userId})` }
          ]);
        } else if (text === 'ขอรหัสสอบ') {
          await pushLineMessage(userId, [
            { type: 'text', text: 'กรุณาพิมพ์: ผูกบัญชี SUP2026-XXXX เพื่อเชื่อมรหัสการสอบของท่านกับบัญชี LINE นี้ครับ' }
          ]);
        }
      }
    }
    res.sendStatus(200);
  } catch (err) {
    console.error(err);
    res.sendStatus(500);
  }
});

app.listen(PORT, () => {
  console.log(`Server listening on port ${PORT}`);
});
