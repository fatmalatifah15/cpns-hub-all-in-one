// CPNS Hub All-in-One — Cloudflare Pages Worker + D1 Database (Auth, Sync & Admin Audit)

const GITHUB_INDEX_URL = 'https://raw.githubusercontent.com/fatmalatifah15/cpns-hub-all-in-one/main/index.html';
const SESSION_COOKIE = 'cpns_session';
const SESSION_DAYS = 30;
const VALID_TIERS = new Set(['free', 'pro', 'vip']);

function normalizeTier(tier) {
  const t = String(tier || 'free').toLowerCase();
  return VALID_TIERS.has(t) ? t : 'free';
}

function effectiveTier(role, tier) {
  return role === 'admin' ? 'vip' : normalizeTier(tier);
}

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders
    }
  });
}

function toHex(buf) {
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function randomHex(bytes = 32) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return toHex(arr);
}

async function hashPassword(password, saltHex) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: enc.encode(saltHex), iterations: 100000, hash: 'SHA-256' },
    key,
    256
  );
  return toHex(bits);
}

function parseDeviceLabel(ua = '') {
  if (/iPad/i.test(ua)) return 'iPad';
  if (/iPhone/i.test(ua)) return 'iPhone';
  if (/Android/i.test(ua)) return /Mobile/i.test(ua) ? 'Android HP' : 'Android Tablet';
  if (/Windows/i.test(ua)) return 'Windows';
  if (/Macintosh/i.test(ua)) return 'Mac';
  return 'Browser';
}

function getTokenFromRequest(request) {
  const auth = request.headers.get('Authorization') || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`));
  return match ? decodeURIComponent(match[1]) : null;
}

function makeSessionCookie(token, maxAgeSec) {
  return `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSec}`;
}

async function logAudit(db, userId, username, action, detail, request) {
  try {
    const ua = parseDeviceLabel(request.headers.get('User-Agent') || '');
    await db.prepare(
      'INSERT INTO audit_logs (user_id, username, action, detail, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).bind(userId || null, username || 'anonymous', action, detail || '', ua, new Date().toISOString()).run();
  } catch (e) {
    console.error('Audit log error:', e);
  }
}

async function ensureDefaultAdmin(db) {
  const countRow = await db.prepare('SELECT COUNT(*) AS cnt FROM users').first();
  if (countRow && countRow.cnt > 0) return;
  const salt = randomHex(16);
  const hash = await hashPassword('admin123', salt);
  const now = new Date().toISOString();
  await db.prepare(
    'INSERT OR IGNORE INTO users (username, display_name, password_hash, salt, role, tier, created_at, last_active_at, tier_updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
  ).bind('admin', 'Administrator', hash, salt, 'admin', 'vip', now, now, now).run();
}

async function getAuthUser(db, request) {
  const token = getTokenFromRequest(request);
  if (!token) return null;
  const now = new Date().toISOString();
  const row = await db.prepare(
    `SELECT u.id, u.username, u.display_name, u.role, u.tier, u.tier_note, u.tier_updated_at, u.created_at, u.last_login_at, s.token
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token = ? AND s.expires_at > ?`
  ).bind(token, now).first();
  return row || null;
}

async function createSession(db, userId) {
  const token = randomHex(32);
  const now = new Date();
  const exp = new Date(now.getTime() + SESSION_DAYS * 86400 * 1000);
  await db.prepare(
    'INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)'
  ).bind(token, userId, now.toISOString(), exp.toISOString()).run();
  return token;
}

async function handleApi(request, env) {
  const db = env.DB;
  if (!db) {
    return json({ error: 'Database D1 (DB) belum terhubung di environment Cloudflare Pages.' }, 500);
  }

  await ensureDefaultAdmin(db);

  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  // ---------- POST /api/auth/register ----------
  if (path === '/api/auth/register' && method === 'POST') {
    const body = await request.json().catch(() => ({}));
    const rawUser = String(body.username || '').trim().toLowerCase();
    const displayName = String(body.displayName || rawUser).trim().slice(0, 50);
    const password = String(body.password || '');

    if (!/^[a-z0-9_.-]{3,24}$/.test(rawUser)) {
      return json({ error: 'Username harus 3–24 karakter (huruf kecil, angka, titik, atau underscore).' }, 400);
    }
    if (password.length < 4) {
      return json({ error: 'Password minimal 4 karakter.' }, 400);
    }

    const exists = await db.prepare('SELECT id FROM users WHERE username = ?').bind(rawUser).first();
    if (exists) {
      return json({ error: 'Username sudah terdaftar. Silakan pilih username lain atau login.' }, 409);
    }

    const salt = randomHex(16);
    const hash = await hashPassword(password, salt);
    const now = new Date().toISOString();
    const res = await db.prepare(
      'INSERT INTO users (username, display_name, password_hash, salt, role, tier, created_at, last_login_at, last_active_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).bind(rawUser, displayName || rawUser, hash, salt, 'user', 'free', now, now, now).run();

    const userId = res.meta?.last_row_id;
    const token = await createSession(db, userId);
    await logAudit(db, userId, rawUser, 'REGISTER', `Pendaftaran akun baru (${displayName})`, request);

    return json(
      { user: { id: userId, username: rawUser, displayName: displayName || rawUser, role: 'user', tier: 'free', effectiveTier: 'free' }, token },
      201,
      { 'Set-Cookie': makeSessionCookie(token, SESSION_DAYS * 86400) }
    );
  }

  // ---------- POST /api/auth/login ----------
  if (path === '/api/auth/login' && method === 'POST') {
    const body = await request.json().catch(() => ({}));
    const username = String(body.username || '').trim().toLowerCase();
    const password = String(body.password || '');

    const user = await db.prepare('SELECT * FROM users WHERE username = ?').bind(username).first();
    if (!user) {
      return json({ error: 'Username atau password salah.' }, 401);
    }
    const calcHash = await hashPassword(password, user.salt);
    if (calcHash !== user.password_hash) {
      return json({ error: 'Username atau password salah.' }, 401);
    }

    const now = new Date().toISOString();
    await db.prepare('UPDATE users SET last_login_at = ?, last_active_at = ? WHERE id = ?').bind(now, now, user.id).run();
    const token = await createSession(db, user.id);
    await logAudit(db, user.id, user.username, 'LOGIN', `Login berhasil (role: ${user.role})`, request);

    const prog = await db.prepare('SELECT state_json, updated_at FROM user_progress WHERE user_id = ?').bind(user.id).first();
    return json(
      {
        user: {
          id: user.id, username: user.username, displayName: user.display_name, role: user.role,
          tier: normalizeTier(user.tier), effectiveTier: effectiveTier(user.role, user.tier),
          tierNote: user.tier_note || '', tierUpdatedAt: user.tier_updated_at || null
        },
        token,
        progress: prog ? JSON.parse(prog.state_json) : null,
        updatedAt: prog ? prog.updated_at : null
      },
      200,
      { 'Set-Cookie': makeSessionCookie(token, SESSION_DAYS * 86400) }
    );
  }

  // ---------- POST /api/auth/logout ----------
  if (path === '/api/auth/logout' && method === 'POST') {
    const user = await getAuthUser(db, request);
    if (user) {
      await db.prepare('DELETE FROM sessions WHERE token = ?').bind(user.token).run();
      await logAudit(db, user.id, user.username, 'LOGOUT', 'Logout dari aplikasi', request);
    }
    return json({ ok: true }, 200, { 'Set-Cookie': makeSessionCookie('', 0) });
  }

  // ---------- GET /api/auth/me ----------
  if (path === '/api/auth/me' && method === 'GET') {
    const user = await getAuthUser(db, request);
    if (!user) return json({ user: null });
    const now = new Date().toISOString();
    await db.prepare('UPDATE users SET last_active_at = ? WHERE id = ?').bind(now, user.id).run();
    const prog = await db.prepare('SELECT state_json, updated_at FROM user_progress WHERE user_id = ?').bind(user.id).first();
    return json({
      user: {
        id: user.id, username: user.username, displayName: user.display_name, role: user.role,
        tier: normalizeTier(user.tier), effectiveTier: effectiveTier(user.role, user.tier),
        tierNote: user.tier_note || '', tierUpdatedAt: user.tier_updated_at || null
      },
      progress: prog ? JSON.parse(prog.state_json) : null,
      updatedAt: prog ? prog.updated_at : null
    });
  }

  // ---------- POST /api/auth/change-password ----------
  if (path === '/api/auth/change-password' && method === 'POST') {
    const user = await getAuthUser(db, request);
    if (!user) return json({ error: 'Harus login terlebih dahulu.' }, 401);
    const body = await request.json().catch(() => ({}));
    const oldPassword = String(body.oldPassword || '');
    const newPassword = String(body.newPassword || '');
    if (newPassword.length < 4) return json({ error: 'Password baru minimal 4 karakter.' }, 400);

    const dbUser = await db.prepare('SELECT password_hash, salt FROM users WHERE id = ?').bind(user.id).first();
    const checkHash = await hashPassword(oldPassword, dbUser.salt);
    if (checkHash !== dbUser.password_hash) return json({ error: 'Password lama tidak sesuai.' }, 400);

    const newSalt = randomHex(16);
    const newHash = await hashPassword(newPassword, newSalt);
    await db.prepare('UPDATE users SET password_hash = ?, salt = ? WHERE id = ?').bind(newHash, newSalt, user.id).run();
    await logAudit(db, user.id, user.username, 'CHANGE_PASSWORD', 'Pengguna mengganti password', request);
    return json({ ok: true });
  }

  // ---------- PUT /api/progress ----------
  if (path === '/api/progress' && method === 'PUT') {
    const user = await getAuthUser(db, request);
    if (!user) return json({ error: 'Unauthorized' }, 401);

    const body = await request.json().catch(() => ({}));
    const stateObj = body.state;
    const metrics = body.metrics || {};
    const eventAction = body.eventAction || null;
    const eventDetail = body.eventDetail || '';
    if (!stateObj || typeof stateObj !== 'object') {
      return json({ error: 'Payload state tidak valid.' }, 400);
    }

    const now = new Date().toISOString();
    await db.prepare(
      `INSERT INTO user_progress (user_id, state_json, phase_pct, syllabus_done, streak, tryout_count, best_score, passed_count, error_count, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         state_json = excluded.state_json,
         phase_pct = excluded.phase_pct,
         syllabus_done = excluded.syllabus_done,
         streak = excluded.streak,
         tryout_count = excluded.tryout_count,
         best_score = excluded.best_score,
         passed_count = excluded.passed_count,
         error_count = excluded.error_count,
         updated_at = excluded.updated_at`
    ).bind(
      user.id,
      JSON.stringify(stateObj),
      Number(metrics.phasePct || 0),
      Number(metrics.syllabusDone || 0),
      Number(metrics.streak || 0),
      Number(metrics.tryoutCount || 0),
      Number(metrics.bestScore || 0),
      Number(metrics.passedCount || 0),
      Number(metrics.errorCount || 0),
      now
    ).run();

    await db.prepare('UPDATE users SET last_active_at = ? WHERE id = ?').bind(now, user.id).run();
    if (eventAction) {
      await logAudit(db, user.id, user.username, eventAction, eventDetail, request);
    }

    return json({ ok: true, updatedAt: now });
  }

  // ---------- GET /api/leaderboard (Peringkat XP Antar User) ----------
  if (path === '/api/leaderboard' && method === 'GET') {
    const me = await getAuthUser(db, request);
    if (!me) return json({ error: 'Unauthorized' }, 401);

    const rows = await db.prepare(
      `SELECT u.id, u.username, u.display_name, u.role, u.tier,
              p.state_json,
              COALESCE(p.phase_pct, 0) AS phase_pct,
              COALESCE(p.syllabus_done, 0) AS syllabus_done,
              COALESCE(p.streak, 0) AS streak,
              COALESCE(p.tryout_count, 0) AS tryout_count
       FROM users u
       LEFT JOIN user_progress p ON p.user_id = u.id`
    ).all();

    const ranked = (rows.results || []).map(r => {
      let doneTasks = Math.round((Number(r.phase_pct || 0) / 100) * 20);
      let kisiDone = Number(r.syllabus_done || 0);
      let fcDone = 0;
      let totalTo = Number(r.tryout_count || 0);
      let streak = Number(r.streak || 0);
      let avatar = null;
      if (r.state_json) {
        try {
          const st = JSON.parse(r.state_json);
          if (st.phaseTasks) doneTasks = Object.values(st.phaseTasks).filter(Boolean).length;
          if (st.masteredSyllabus) kisiDone = Object.values(st.masteredSyllabus).filter(Boolean).length;
          if (st.masteredFlashcards) fcDone = Object.values(st.masteredFlashcards).filter(Boolean).length;
          if (Array.isArray(st.scoreHistory)) totalTo = st.scoreHistory.length;
          if (typeof st.streak === 'number') streak = st.streak;
          if (st.avatar && typeof st.avatar === 'object' && (st.avatar.type === 'photo' || st.avatar.type === 'icon') && typeof st.avatar.value === 'string') {
            avatar = { type: st.avatar.type, value: st.avatar.value.slice(0, 60000), bg: typeof st.avatar.bg === 'string' ? st.avatar.bg.slice(0, 120) : '' };
          }
        } catch {}
      }
      const xp = (doneTasks * 20) + (kisiDone * 25) + (fcDone * 10) + (totalTo * 50) + (streak * 15);
      let level = 1, levelName = 'Pejuang Pemula';
      if (xp >= 800) { level = 4; levelName = 'Kandidat NIP'; }
      else if (xp >= 450) { level = 3; levelName = 'Siap Tempur SKD'; }
      else if (xp >= 150) { level = 2; levelName = 'Pembelajar Konsisten'; }
      return {
        id: r.id,
        displayName: r.display_name || r.username,
        username: r.username,
        tier: effectiveTier(r.role, r.tier),
        avatar,
        xp, level, levelName, streak, tryoutCount: totalTo,
        isMe: r.id === me.id
      };
    }).sort((a, b) => (b.xp - a.xp) || (b.streak - a.streak) || (b.tryoutCount - a.tryoutCount));

    const withRank = ranked.map((u, idx) => ({ ...u, rank: idx + 1 }));
    const meEntry = withRank.find(u => u.isMe) || null;
    return json({
      totalUsers: withRank.length,
      leaderboard: withRank,
      me: meEntry
    });
  }

  // ---------- POST /api/payments/submit (Upload Bukti Transfer & Buat Link WA) ----------
  if (path === '/api/payments/submit' && method === 'POST') {
    const user = await getAuthUser(db, request);
    if (!user) return json({ error: 'Silakan login terlebih dahulu.' }, 401);
    const body = await request.json().catch(() => ({}));
    const reqTier = normalizeTier(body.tier);
    if (reqTier === 'free') return json({ error: 'Pilih paket Pro atau VIP.' }, 400);
    const proofData = String(body.proofData || '');
    if (!/^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(proofData) || proofData.length > 450000) {
      return json({ error: 'File bukti transfer tidak valid atau terlalu besar.' }, 400);
    }
    const amount = reqTier === 'vip' ? 'Rp 99.000' : 'Rp 49.000';
    const note = String(body.note || '').trim().slice(0, 140);
    const viewKey = randomHex(12);
    const now = new Date().toISOString();
    const res = await db.prepare(
      `INSERT INTO payment_proofs (user_id, username, display_name, requested_tier, amount, proof_data, view_key, note, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`
    ).bind(user.id, user.username, user.display_name || user.username, reqTier, amount, proofData, viewKey, note, now).run();
    const payId = res.meta?.last_row_id;
    await logAudit(db, user.id, user.username, 'SUBMIT_PAYMENT', `Upload bukti transfer #PAY-${payId} (${reqTier.toUpperCase()} ${amount})`, request);
    const origin = new URL(request.url).origin;
    return json({
      ok: true,
      id: payId,
      proofUrl: `${origin}/api/payments/proof/${payId}?k=${viewKey}`,
      amount,
      tier: reqTier
    }, 201);
  }

  // ---------- GET /api/payments/proof/:id?k=... (Buka Gambar Bukti Transfer dari Link WA/Admin) ----------
  const proofMatch = path.match(/^\/api\/payments\/proof\/(\d+)$/);
  if (proofMatch && method === 'GET') {
    const payId = Number(proofMatch[1]);
    const k = url.searchParams.get('k') || '';
    const row = await db.prepare('SELECT proof_data, view_key FROM payment_proofs WHERE id = ?').bind(payId).first();
    if (!row || !k || row.view_key !== k) {
      return new Response('Bukti transfer tidak ditemukan atau tautan tidak valid.', { status: 404 });
    }
    const m = String(row.proof_data).match(/^data:(image\/[a-z]+);base64,(.+)$/);
    if (!m) return new Response('Format gambar rusak.', { status: 500 });
    const bin = atob(m[2]);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new Response(bytes, {
      status: 200,
      headers: { 'Content-Type': m[1], 'Cache-Control': 'private, max-age=3600' }
    });
  }

  // ===================== ADMIN ENDPOINTS =====================
  if (path.startsWith('/api/admin/')) {
    const user = await getAuthUser(db, request);
    if (!user) return json({ error: 'Unauthorized' }, 401);
    if (user.role !== 'admin') return json({ error: 'Akses ditolak. Khusus Admin.' }, 403);

    // GET /api/admin/stats
    if (path === '/api/admin/stats' && method === 'GET') {
      const sevenDaysAgo = new Date(Date.now() - 7 * 86400 * 1000).toISOString();
      const summary = await db.prepare(
        `SELECT
          (SELECT COUNT(*) FROM users) AS totalUsers,
          (SELECT COUNT(*) FROM users WHERE last_active_at >= ?) AS active7d,
          (SELECT COALESCE(SUM(tryout_count), 0) FROM user_progress) AS totalTryouts,
          (SELECT COALESCE(SUM(passed_count), 0) FROM user_progress) AS totalPassed,
          (SELECT COALESCE(SUM(error_count), 0) FROM user_progress) AS totalErrors,
          (SELECT ROUND(COALESCE(AVG(phase_pct), 0)) FROM user_progress) AS avgPhasePct,
          (SELECT ROUND(COALESCE(AVG(NULLIF(best_score, 0)), 0)) FROM user_progress) AS avgBestScore`
      ).bind(sevenDaysAgo).first();

      const usersRes = await db.prepare(
        `SELECT u.id, u.username, u.display_name, u.role, COALESCE(u.tier, 'free') AS tier, COALESCE(u.tier_note, '') AS tier_note, u.tier_updated_at, u.created_at, u.last_login_at, u.last_active_at,
                COALESCE(p.phase_pct, 0) AS phase_pct,
                COALESCE(p.syllabus_done, 0) AS syllabus_done,
                COALESCE(p.streak, 0) AS streak,
                COALESCE(p.tryout_count, 0) AS tryout_count,
                COALESCE(p.best_score, 0) AS best_score,
                COALESCE(p.passed_count, 0) AS passed_count,
                COALESCE(p.error_count, 0) AS error_count
         FROM users u
         LEFT JOIN user_progress p ON p.user_id = u.id
         ORDER BY COALESCE(u.last_active_at, u.created_at) DESC`
      ).all();

      const logsRes = await db.prepare(
        `SELECT id, user_id, username, action, detail, user_agent, created_at
         FROM audit_logs
         ORDER BY id DESC
         LIMIT 100`
      ).all();

      const payRes = await db.prepare(
        `SELECT id, user_id, username, display_name, requested_tier, amount, view_key, note, status, created_at, reviewed_at
         FROM payment_proofs
         ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, id DESC
         LIMIT 50`
      ).all().catch(() => ({ results: [] }));

      return json({
        summary,
        users: usersRes.results || [],
        auditLogs: logsRes.results || [],
        payments: payRes.results || []
      });
    }

    // POST /api/admin/user-role
    if (path === '/api/admin/user-role' && method === 'POST') {
      const body = await request.json().catch(() => ({}));
      const targetId = Number(body.userId);
      const newRole = body.role === 'admin' ? 'admin' : 'user';
      if (!targetId || targetId === user.id) {
        return json({ error: 'Tidak dapat mengubah role akun sendiri.' }, 400);
      }
      const target = await db.prepare('SELECT username FROM users WHERE id = ?').bind(targetId).first();
      if (!target) return json({ error: 'User tidak ditemukan.' }, 404);
      await db.prepare('UPDATE users SET role = ? WHERE id = ?').bind(newRole, targetId).run();
      await logAudit(db, user.id, user.username, 'ADMIN_ROLE_CHANGE', `Ubah role @${target.username} menjadi ${newRole}`, request);
      return json({ ok: true });
    }

    // POST /api/admin/payment-review (Approve/Reject Bukti Transfer & Otomatis Aktifkan Tier)
    if (path === '/api/admin/payment-review' && method === 'POST') {
      const body = await request.json().catch(() => ({}));
      const payId = Number(body.paymentId);
      const act = body.action === 'approve' ? 'approved' : (body.action === 'reject' ? 'rejected' : '');
      if (!payId || !act) return json({ error: 'Parameter tidak valid.' }, 400);
      const pay = await db.prepare('SELECT * FROM payment_proofs WHERE id = ?').bind(payId).first();
      if (!pay) return json({ error: 'Data pembayaran tidak ditemukan.' }, 404);
      const now = new Date().toISOString();
      await db.prepare('UPDATE payment_proofs SET status = ?, reviewed_at = ? WHERE id = ?').bind(act, now, payId).run();
      if (act === 'approved') {
        await db.prepare('UPDATE users SET tier = ?, tier_note = ?, tier_updated_at = ? WHERE id = ?')
          .bind(normalizeTier(pay.requested_tier), `Transfer #PAY-${payId}`, now, pay.user_id).run();
        await logAudit(db, user.id, user.username, 'ADMIN_PAYMENT_APPROVE', `Setujui #PAY-${payId} & aktifkan ${pay.requested_tier.toUpperCase()} untuk @${pay.username}`, request);
      } else {
        await logAudit(db, user.id, user.username, 'ADMIN_PAYMENT_REJECT', `Tolak bukti transfer #PAY-${payId} milik @${pay.username}`, request);
      }
      return json({ ok: true, status: act });
    }

    // POST /api/admin/user-tier (Admin atur tier langganan user pasca pembayaran QRIS)
    if (path === '/api/admin/user-tier' && method === 'POST') {
      const body = await request.json().catch(() => ({}));
      const targetId = Number(body.userId);
      const newTier = normalizeTier(body.tier);
      const note = String(body.note || '').trim().slice(0, 140);
      if (!targetId) return json({ error: 'User tidak valid.' }, 400);
      const target = await db.prepare('SELECT username, tier FROM users WHERE id = ?').bind(targetId).first();
      if (!target) return json({ error: 'User tidak ditemukan.' }, 404);
      const now = new Date().toISOString();
      await db.prepare('UPDATE users SET tier = ?, tier_note = ?, tier_updated_at = ? WHERE id = ?')
        .bind(newTier, note, now, targetId).run();
      await logAudit(
        db, user.id, user.username, 'ADMIN_TIER_CHANGE',
        `Ubah tier @${target.username}: ${target.tier || 'free'} -> ${newTier}${note ? ` (${note})` : ''}`,
        request
      );
      return json({ ok: true, tier: newTier, tierUpdatedAt: now });
    }

    // POST /api/admin/reset-password
    if (path === '/api/admin/reset-password' && method === 'POST') {
      const body = await request.json().catch(() => ({}));
      const targetId = Number(body.userId);
      const newPassword = String(body.newPassword || '');
      if (!targetId || newPassword.length < 4) {
        return json({ error: 'Password baru minimal 4 karakter.' }, 400);
      }
      const target = await db.prepare('SELECT username FROM users WHERE id = ?').bind(targetId).first();
      if (!target) return json({ error: 'User tidak ditemukan.' }, 404);
      const salt = randomHex(16);
      const hash = await hashPassword(newPassword, salt);
      await db.prepare('UPDATE users SET password_hash = ?, salt = ? WHERE id = ?').bind(hash, salt, targetId).run();
      await db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetId).run();
      await logAudit(db, user.id, user.username, 'ADMIN_RESET_PASSWORD', `Reset password akun @${target.username}`, request);
      return json({ ok: true });
    }

    // DELETE /api/admin/user/:id
    const delMatch = path.match(/^\/api\/admin\/user\/(\d+)$/);
    if (delMatch && method === 'DELETE') {
      const targetId = Number(delMatch[1]);
      if (targetId === user.id) return json({ error: 'Tidak dapat menghapus akun sendiri.' }, 400);
      const target = await db.prepare('SELECT username FROM users WHERE id = ?').bind(targetId).first();
      if (!target) return json({ error: 'User tidak ditemukan.' }, 404);
      await db.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetId).run();
      await db.prepare('DELETE FROM user_progress WHERE user_id = ?').bind(targetId).run();
      await db.prepare('DELETE FROM users WHERE id = ?').bind(targetId).run();
      await logAudit(db, user.id, user.username, 'ADMIN_DELETE_USER', `Hapus akun @${target.username}`, request);
      return json({ ok: true });
    }
  }

  return json({ error: 'Endpoint tidak ditemukan.' }, 404);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      return handleApi(request, env);
    }
    if (url.pathname === '/icon-192.svg' || url.pathname === '/icon-512.svg') {
      const sz = url.pathname.includes('512') ? 512 : 192;
      const svgIcon = `<svg xmlns="http://www.w3.org/2000/svg" width="${sz}" height="${sz}" viewBox="0 0 512 512">
  <defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#0ea5e9"/><stop offset="100%" stop-color="#0369a1"/></linearGradient></defs>
  <rect width="512" height="512" rx="116" fill="url(#g)"/>
  <circle cx="404" cy="112" r="44" fill="#38bdf8" fill-opacity="0.35"/>
  <text x="50%" y="54%" dominant-baseline="middle" text-anchor="middle" fill="#ffffff" font-family="system-ui,-apple-system,sans-serif" font-weight="800" font-size="210" letter-spacing="-8">CP</text>
  <circle cx="388" cy="368" r="24" fill="#fde047"/>
</svg>`;
      return new Response(svgIcon, {
        headers: { 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'public, max-age=86400' }
      });
    }
    if (url.pathname === '/manifest.json') {
      return new Response(JSON.stringify({
        name: 'CPNS Hub — Belajar CPNS Setiap Hari',
        short_name: 'CPNS Hub',
        start_url: '/',
        scope: '/',
        display: 'standalone',
        orientation: 'portrait-primary',
        background_color: '#f0f7ff',
        theme_color: '#0ea5e9',
        description: 'Aplikasi belajar CPNS interaktif all-in-one: 5 Fase, 21 Materi SKD 2026, 47 Paket Tryout CAT & Streak Harian.',
        icons: [
          { src: '/icon-192.svg', sizes: '192x192', type: 'image/svg+xml', purpose: 'any maskable' },
          { src: '/icon-512.svg', sizes: '512x512', type: 'image/svg+xml', purpose: 'any maskable' }
        ],
        shortcuts: [
          { name: 'Mulai Tryout CAT', short_name: 'Tryout CAT', url: '/?tab=timer', icons: [{ src: '/icon-192.svg', sizes: '192x192' }] },
          { name: 'Buka Rak Materi', short_name: 'Materi', url: '/?tab=resources', icons: [{ src: '/icon-192.svg', sizes: '192x192' }] },
          { name: 'Capaian & Catatan Salah', short_name: 'Capaian', url: '/?tab=evaluator', icons: [{ src: '/icon-192.svg', sizes: '192x192' }] }
        ]
      }), { headers: { 'Content-Type': 'application/manifest+json; charset=utf-8' } });
    }
    if (url.pathname === '/sw.js') {
      const sw = `const CACHE_NAME = 'cpns-hub-pwa-v2';
const APP_SHELL = ['/', '/manifest.json', '/icon-192.svg'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE_NAME).then(c => c.addAll(APP_SHELL)).catch(() => {}).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.pathname.startsWith('/api/') || u.origin !== self.location.origin) return;
  e.respondWith(
    fetch(e.request).then(res => {
      if (res && res.ok) { const cp = res.clone(); caches.open(CACHE_NAME).then(c => c.put(e.request, cp)); }
      return res;
    }).catch(() => caches.match(e.request).then(r => r || caches.match('/')))
  );
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(list => {
    for (const c of list) { if ('focus' in c) return c.focus(); }
    if (self.clients.openWindow) return self.clients.openWindow('/');
  }));
});`;
      return new Response(sw, { headers: { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'no-cache' } });
    }
    if (url.pathname === '/favicon.ico') {
      return new Response(null, { status: 204 });
    }
    const resp = await fetch(GITHUB_INDEX_URL, {
      cf: { cacheTtl: 60, cacheEverything: true }
    });
    if (!resp.ok) {
      return new Response('Gagal memuat CPNS Hub dari GitHub.', { status: 502 });
    }
    const html = await resp.text();
    return new Response(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'public, max-age=60, s-maxage=300',
        'X-Content-Type-Options': 'nosniff'
      }
    });
  }
};
