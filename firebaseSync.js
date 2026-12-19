// firebaseSync.js
import admin from 'firebase-admin';

let db = null;
let initialized = false;

export function initFirebaseAdmin() {
  if (initialized) return db;
  initialized = true;

  const rawJson = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
  if (!rawJson || !rawJson.trim()) {
    console.warn('[FirebaseSync] ยังไม่ได้ตั้งค่า FIREBASE_SERVICE_ACCOUNT_JSON');
    return null;
  }

  try {
    const parsed = JSON.parse(rawJson);
    if (!admin.apps.length) {
      admin.initializeApp({
        credential: admin.credential.cert(parsed)
      });
    }
    db = admin.firestore();
    console.log('[FirebaseSync] เชื่อมต่อ Cloud Firestore สำเร็จแล้ว');
    return db;
  } catch (err) {
    console.error('[FirebaseSync] แปลง FIREBASE_SERVICE_ACCOUNT_JSON ไม่สำเร็จ:', err.message);
    return null;
  }
}

export function getDb() {
  return db || initFirebaseAdmin();
}

export function registerFirebaseSyncRoutes(app, options = {}) {
  const { requireAdminAuth } = options;
  initFirebaseAdmin();

  // ดึงข้อมูลกลางของระบบสอบ
  app.get('/api/sync/state', async (req, res) => {
    try {
      const firestore = getDb();
      if (!firestore) {
        return res.status(503).json({
          ok: false,
          error: 'Firestore ยังไม่ได้เชื่อมต่อหรือยังไม่ได้ตั้งค่า FIREBASE_SERVICE_ACCOUNT_JSON'
        });
      }

      const [catalogSnap, examineesSnap] = await Promise.all([
        firestore.collection('thaicops_exam').doc('catalog').get(),
        firestore.collection('thaicops_exam').doc('examinees').get()
      ]);

      const catalogData = catalogSnap.exists ? catalogSnap.data() : {};
      const examineesData = examineesSnap.exists ? examineesSnap.data() : {};

      return res.json({
        ok: true,
        data: {
          questions: Array.isArray(catalogData.questions) ? catalogData.questions : [],
          examSets: Array.isArray(catalogData.examSets) ? catalogData.examSets : [],
          examinees: Array.isArray(examineesData.examinees) ? examineesData.examinees : [],
          paymentOrders: Array.isArray(examineesData.paymentOrders) ? examineesData.paymentOrders : [],
          recoveryRequests: Array.isArray(examineesData.recoveryRequests) ? examineesData.recoveryRequests : [],
          adminConfig: examineesData.adminConfig && typeof examineesData.adminConfig === 'object'
            ? examineesData.adminConfig
            : null,
          updatedAt: {
            catalog: catalogData.updatedAt || null,
            examinees: examineesData.updatedAt || null
          }
        }
      });
    } catch (err) {
      console.error('[FirebaseSync] GET /api/sync/state error:', err);
      return res.status(500).json({ ok: false, error: 'ไม่สามารถดึงข้อมูลจาก Firestore ได้' });
    }
  });

  // อัปเดตคลังข้อสอบและชุดข้อสอบ (เฉพาะ Admin)
  const catalogMiddlewares = typeof requireAdminAuth === 'function' ? [requireAdminAuth] : [];
  app.put('/api/sync/catalog', ...catalogMiddlewares, async (req, res) => {
    try {
      const firestore = getDb();
      if (!firestore) {
        return res.status(503).json({ ok: false, error: 'Firestore ยังไม่ได้เชื่อมต่อ' });
      }

      const { questions, examSets } = req.body || {};
      const payload = {
        updatedAt: new Date().toISOString()
      };
      if (Array.isArray(questions)) payload.questions = questions;
      if (Array.isArray(examSets)) payload.examSets = examSets;

      await firestore.collection('thaicops_exam').doc('catalog').set(payload, { merge: true });

      return res.json({
        ok: true,
        counts: {
          questions: Array.isArray(questions) ? questions.length : undefined,
          examSets: Array.isArray(examSets) ? examSets.length : undefined
        }
      });
    } catch (err) {
      console.error('[FirebaseSync] PUT /api/sync/catalog error:', err);
      return res.status(500).json({ ok: false, error: 'บันทึกคลังข้อสอบลง Firestore ไม่สำเร็จ' });
    }
  });

  // อัปเดตข้อมูลผู้เข้าสอบ คำขอชำระเงิน กู้รหัส และตั้งค่า Admin (เฉพาะ Admin)
  const examineeMiddlewares = typeof requireAdminAuth === 'function' ? [requireAdminAuth] : [];
  app.put('/api/sync/examinees', ...examineeMiddlewares, async (req, res) => {
    try {
      const firestore = getDb();
      if (!firestore) {
        return res.status(503).json({ ok: false, error: 'Firestore ยังไม่ได้เชื่อมต่อ' });
      }

      const { examinees, paymentOrders, recoveryRequests, adminConfig } = req.body || {};
      const payload = {
        updatedAt: new Date().toISOString()
      };
      if (Array.isArray(examinees)) payload.examinees = examinees;
      if (Array.isArray(paymentOrders)) payload.paymentOrders = paymentOrders;
      if (Array.isArray(recoveryRequests)) payload.recoveryRequests = recoveryRequests;
      if (adminConfig && typeof adminConfig === 'object') payload.adminConfig = adminConfig;

      await firestore.collection('thaicops_exam').doc('examinees').set(payload, { merge: true });

      return res.json({ ok: true });
    } catch (err) {
      console.error('[FirebaseSync] PUT /api/sync/examinees error:', err);
      return res.status(500).json({ ok: false, error: 'บันทึกข้อมูลผู้สมัครลง Firestore ไม่สำเร็จ' });
    }
  });

  // ผู้สมัครส่งคำขอชำระเงินจากหน้าเว็บ
  app.post('/api/sync/payment-orders', async (req, res) => {
    try {
      const firestore = getDb();
      if (!firestore) {
        return res.status(503).json({ ok: false, error: 'Firestore ยังไม่ได้เชื่อมต่อ' });
      }

      const order = req.body || {};
      if (!order.orderNo && !order.id) {
        return res.status(400).json({ ok: false, error: 'ข้อมูลคำขอชำระเงินไม่ครบถ้วน' });
      }

      const docRef = firestore.collection('thaicops_exam').doc('examinees');
      await firestore.runTransaction(async (tx) => {
        const snap = await tx.get(docRef);
        const current = snap.exists ? snap.data() : {};
        const list = Array.isArray(current.paymentOrders) ? current.paymentOrders : [];
        const exists = list.some(
          (item) => (order.orderNo && item.orderNo === order.orderNo) || (order.id && item.id === order.id)
        );
        const nextList = exists ? list : [order, ...list];
        tx.set(
          docRef,
          {
            paymentOrders: nextList,
            updatedAt: new Date().toISOString()
          },
          { merge: true }
        );
      });

      return res.json({ ok: true });
    } catch (err) {
      console.error('[FirebaseSync] POST /api/sync/payment-orders error:', err);
      return res.status(500).json({ ok: false, error: 'บันทึกคำขอชำระเงินลง Firestore ไม่สำเร็จ' });
    }
  });
    // ดึงจำนวนผู้เข้าชมเว็บไซต์จาก Firestore (เก็บถาวร ไม่รีเซ็ตเมื่อ Render รีสตาร์ท)
  app.get('/api/visitors', async (_req, res) => {
    try {
      const firestore = getDb();
      if (!firestore) {
        return res.status(503).json({ ok: false, error: 'Firestore ยังไม่ได้เชื่อมต่อ' });
      }
      const snap = await firestore.collection('thaicops_exam').doc('stats').get();
      const count = snap.exists ? Number(snap.data().count) || 0 : 0;
      return res.json({ ok: true, count });
    } catch (err) {
      console.error('[FirebaseSync] GET /api/visitors error:', err);
      return res.status(500).json({ ok: false, error: 'ไม่สามารถดึงตัวนับผู้เข้าชมได้' });
    }
  });

  // เพิ่มจำนวนผู้เข้าชมเว็บไซต์ +1 แบบ Atomic (ไม่เพี้ยนแม้มีคนเข้าพร้อมกัน)
  app.post('/api/visitors', async (_req, res) => {
    try {
      const firestore = getDb();
      if (!firestore) {
        return res.status(503).json({ ok: false, error: 'Firestore ยังไม่ได้เชื่อมต่อ' });
      }
      const docRef = firestore.collection('thaicops_exam').doc('stats');
      await docRef.set(
        {
          count: admin.firestore.FieldValue.increment(1),
          updatedAt: new Date().toISOString()
        },
        { merge: true }
      );
      const updatedSnap = await docRef.get();
      const count = updatedSnap.exists ? Number(updatedSnap.data().count) || 0 : 1;
      return res.json({ ok: true, count });
    } catch (err) {
      console.error('[FirebaseSync] POST /api/visitors error:', err);
      return res.status(500).json({ ok: false, error: 'ไม่สามารถอัปเดตตัวนับผู้เข้าชมได้' });
    }
  });
}
