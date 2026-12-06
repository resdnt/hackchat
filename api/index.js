const crypto = require('crypto');

const findEnv = (...suffixes) => {
  const k = Object.keys(process.env).find((n) => suffixes.some((s) => n.endsWith(s)) && process.env[n]);
  return k ? process.env[k] : undefined;
};
const URL_ = findEnv('KV_REST_API_URL', 'UPSTASH_REDIS_REST_URL');
const TOKEN = findEnv('KV_REST_API_TOKEN', 'UPSTASH_REDIS_REST_TOKEN');

const r = async (...cmd) => {
  const res = await fetch(URL_, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + TOKEN },
    body: JSON.stringify(cmd),
  });
  const d = await res.json();
  if (d.error) throw new Error(d.error);
  return d.result;
};

async function getUsers() {
  const raw = await r('GET', 'users');
  if (raw) return JSON.parse(raw);
  // İlk çalıştırma: admin + 9 kullanıcı, rastgele şifreler (admin panelinde görünür)
  const users = { admin: { password: process.env.ADMIN_PASSWORD || 'admin123', admin: true } };
  for (let i = 1; i <= 9; i++) users['user' + i] = { password: crypto.randomBytes(4).toString('hex') };
  await saveUsers(users);
  return users;
}
const saveUsers = (u) => r('SET', 'users', JSON.stringify(u));

async function log(type, user, ip, extra = '') {
  await r('LPUSH', 'audit', JSON.stringify({ t: Date.now(), type, user, ip, extra }));
  await r('LTRIM', 'audit', 0, 499);
}

const validName = (n) => typeof n === 'string' && /^[\w.-]{2,20}$/.test(n);

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).end();
  const b = req.body || {};
  const ip = String(req.headers['x-forwarded-for'] || '?').split(',')[0].trim();
  const out = (o, c = 200) => res.status(c).json(o);

  try {
    if (!URL_ || !TOKEN) return out({ error: 'Veritabani degiskenleri bulunamadi (KV_REST_API_URL / TOKEN)' }, 500);
    const users = await getUsers();

    if (b.action === 'login') {
      const u = typeof b.username === 'string' ? users[b.username] : null;
      if (!u || u.password !== b.password) {
        await log('GIRIS_BASARISIZ', String(b.username || '').slice(0, 30), ip);
        return out({ error: 'ERISIM REDDEDILDI' }, 401);
      }
      const token = crypto.randomBytes(24).toString('hex');
      await r('SET', 'sess:' + token, b.username, 'EX', 86400);
      await log('GIRIS_BASARILI', b.username, ip);
      return out({ token, username: b.username, admin: !!u.admin });
    }

    const name = typeof b.token === 'string' ? await r('GET', 'sess:' + b.token) : null;
    const me = name && users[name];
    if (!me) return out({ error: 'auth' }, 401);

    if (b.action === 'logout') {
      await r('DEL', 'sess:' + b.token);
      await log('CIKIS', name, ip);
      return out({ ok: true });
    }

    if (b.action === 'messages') {
      const raw = await r('LRANGE', 'msgs', -100, -1);
      return out({ msgs: raw.map((x) => JSON.parse(x)), me: name, admin: !!me.admin });
    }

    if (b.action === 'send') {
      const text = String(b.text || '').trim().slice(0, 500);
      if (!text) return out({ error: 'bos' }, 400);
      await r('RPUSH', 'msgs', JSON.stringify({ t: Date.now(), user: name, text }));
      await r('LTRIM', 'msgs', -200, -1);
      return out({ ok: true });
    }

    // ---- Admin ----
    if (!me.admin) return out({ error: 'yetkisiz' }, 403);

    if (b.action === 'admin_data') {
      const raw = await r('LRANGE', 'audit', 0, 199);
      return out({ users, audit: raw.map((x) => JSON.parse(x)) });
    }

    if (b.action === 'admin_update') {
      const old = b.old;
      if (!users[old]) return out({ error: 'Hesap yok' }, 404);
      const newName = b.name || old;
      if (!validName(newName)) return out({ error: 'Gecersiz kullanici adi (2-20, harf/rakam/_.-)' }, 400);
      if (newName !== old && users[newName]) return out({ error: 'Bu ad kullanimda' }, 400);
      const updated = { ...users[old] };
      if (b.password) updated.password = String(b.password).slice(0, 50);
      delete users[old];
      users[newName] = updated;
      await saveUsers(users);
      await log('ADMIN_HESAP_DUZENLE', name, ip, old === newName ? old : old + ' -> ' + newName);
      return out({ ok: true });
    }

    if (b.action === 'admin_delete') {
      const t = users[b.name];
      if (!t) return out({ error: 'Hesap yok' }, 404);
      if (t.admin) return out({ error: 'Admin hesabi silinemez' }, 400);
      delete users[b.name];
      await saveUsers(users);
      await log('ADMIN_HESAP_SIL', name, ip, b.name);
      return out({ ok: true });
    }

    if (b.action === 'admin_create') {
      if (Object.keys(users).length >= 10) return out({ error: 'En fazla 10 hesap' }, 400);
      if (!validName(b.name) || users[b.name]) return out({ error: 'Gecersiz veya kullanimda olan ad' }, 400);
      if (!b.password) return out({ error: 'Sifre gerekli' }, 400);
      users[b.name] = { password: String(b.password).slice(0, 50) };
      await saveUsers(users);
      await log('ADMIN_HESAP_OLUSTUR', name, ip, b.name);
      return out({ ok: true });
    }

    return out({ error: 'bilinmeyen islem' }, 400);
  } catch (e) {
    return out({ error: 'sunucu hatasi: ' + e.message }, 500);
  }
};
