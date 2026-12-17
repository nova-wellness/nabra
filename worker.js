/**
 * نبرة — Nabra proxy worker
 * ------------------------------------------------------------------
 * Holds her Gemini key server-side, proxies TTS, and enforces access.
 *
 * Bindings (set in the Cloudflare dashboard, never in the repo):
 *   KV namespace  USAGE   -> variable name USAGE
 *   Secret        GEMINI_KEY      (optional: can also be pasted in the admin panel)
 *   Secret        CODE_SECRET     (random string, signs admin sessions)
 *   KV            admin:hash      (SHA-256 of her own admin code; no default code exists)
 *
 * Routes
 *   GET  /health
 *   POST /session      {deviceId}                     -> access state
 *   POST /tts          {deviceId, turns, speakers, model}
 *   POST /activate     {deviceId, code}
 *   POST /admin/login  {code}                          -> {token}
 *   POST /admin/key    {token, geminiKey}
 *   POST /admin/codes  {token, level, days, count}     -> {codes:[]}
 *   GET  /admin/stats  ?token=…
 *
 * Access model
 *   trial   48h from first contact, 3 generations
 *   basic   3 generations
 *   second  6 generations
 *   premium 30 days unlimited
 *   master  her admin code: opens the panel, never consumed
 * ------------------------------------------------------------------
 */

const TRIAL_HOURS = 48;
const TRIAL_GENS = 3;
const PUBLIC_DEFAULT = {
  copy: {
    hero: 'صوتك بيبدأ من هنا',
    plans: 'اختاري الخطة اللي تناسبك، والاشتراك بكود بيشتغل على أي جهاز.',
    freeBlurb: 'جرّبي كل حاجة: 48 ساعة و3 توليدات، من غير كارت.'
  },
  prices: { monthly: 149, currency: 'ج.م' },
  pay: { methods: 'فودافون كاش · إنستاباي', note: 'بعد الدفع بيوصلك كود تفعيل على واتساب.' },
  whatsapp: '201060713242',
  trial: { hours: TRIAL_HOURS, gens: TRIAL_GENS },
  free: { maxChars: 600, previews: 20, library: 5, music: false, srt: false, projects: 2 },
  pro: { maxChars: 5000 },
  hiddenVoices: [],
  hiddenScenes: [],
  updatedAt: 0
};
const LEVELS = {
  basic: { grants: 3, days: 0, label: 'أولي' },
  second: { grants: 6, days: 0, label: 'ثانوي' },
  premium: { grants: -1, days: 30, label: 'بريميوم' }
};
const GEMINI = 'https://generativelanguage.googleapis.com/v1beta/interactions';
const DEFAULT_ORIGINS = 'https://nova-wellness.github.io,http://localhost:8080,http://127.0.0.1:8080';

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get('Origin') || '';
    const allowed = (env.ALLOWED_ORIGINS || DEFAULT_ORIGINS).split(',').map((s) => s.trim());

    if (request.method === 'OPTIONS') return preflight(origin, allowed);

    try {
      const path = url.pathname.replace(/\/+$/, '') || '/';

      if (path === '/config' && request.method === 'GET') {
        const cfg = await publicConfig(env);
        return new Response(JSON.stringify(cfg), {
          status: 200,
          headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, corsHeaders(origin, allowed))
        });
      }
      if (path === '/admin/config' && request.method === 'POST') {
        const body = await readJson(request);
        if (!(await checkToken(env, body.token))) return json({ ok: false, error: 'bad_token' }, 401, origin, allowed);
        const cur = await publicConfig(env);
        const patch = body.patch && typeof body.patch === 'object' ? body.patch : {};
        const next = deepMerge(cur, patch);
        next.updatedAt = Date.now();
        await env.USAGE.put('config:public', JSON.stringify(next));
        return json({ ok: true, config: next }, 200, origin, allowed);
      }
      if (path === '/health' && request.method === 'GET') {
        return json({ ok: true, hasKey: !!(await getKey(env)), trialHours: TRIAL_HOURS, trialGens: TRIAL_GENS }, 200, origin, allowed);
      }
      if (path === '/session' && request.method === 'POST') {
        const body = await readJson(request);
        const st = await resolveAccess(env, request, body.deviceId);
        return json(st, 200, origin, allowed);
      }
      if (path === '/activate' && request.method === 'POST') {
        const body = await readJson(request);
        const st = await activate(env, request, body.deviceId, body.code);
        return json(st, st.ok ? 200 : 400, origin, allowed);
      }
      if (path === '/tts' && request.method === 'POST') {
        return await proxyTts(env, request, origin, allowed, true);
      }
      if (path === '/preview' && request.method === 'POST') {
        return await proxyTts(env, request, origin, allowed, false);
      }
      if (path === '/admin/login' && request.method === 'POST') {
        const body = await readJson(request);
        if (!(await adminHash(env))) return json({ ok: false, error: 'needs_setup' }, 409, origin, allowed);
        const token = await adminToken(env, body.code);
        if (!token) return json({ ok: false, error: 'bad_code' }, 401, origin, allowed);
        let owner = false;
        if (body.deviceId) owner = await markOwner(env, request, body.deviceId);
        return json({ ok: true, token, owner }, 200, origin, allowed);
      }
      if (path === '/admin/setup' && request.method === 'POST') {
        const body = await readJson(request);
        if (await adminHash(env)) return json({ ok: false, error: 'already_set' }, 409, origin, allowed);
        const code = normCode(body.code);
        if (code.length < 8) return json({ ok: false, error: 'too_short' }, 400, origin, allowed);
        const id = cleanId(body.deviceId);
        const rec = id ? await env.USAGE.get('dev:' + id, 'json') : null;
        if (!rec || rec.plan !== 'owner') return json({ ok: false, error: 'setup_needs_owner' }, 403, origin, allowed);
        const h = await sha256hex(code);
        await env.USAGE.put('admin:hash', h);
        return json({ ok: true, token: await adminTokenFor(env, h), owner: true }, 200, origin, allowed);
      }
      if (path === '/admin/owners' && request.method === 'POST') {
        const body = await readJson(request);
        if (!(await checkToken(env, body.token))) return json({ ok: false, error: 'bad_token' }, 401, origin, allowed);
        const action = body.action || 'list';
        const list = await env.USAGE.list({ prefix: 'dev:', limit: 1000 });
        const owners = [];
        for (const k of list.keys) {
          const rec = await env.USAGE.get(k.name, 'json');
          if (rec && rec.plan === 'owner') owners.push({ deviceId: rec.deviceId, since: rec.ownerSince || 0, lastSeen: rec.lastSeen || 0 });
        }
        if (action === 'clear') {
          for (const o of owners) {
            const rec = await env.USAGE.get('dev:' + o.deviceId, 'json');
            if (!rec) continue;
            rec.plan = 'trial';
            rec.trialEndsAt = 0;
            rec.used = 99;
            rec.ownerSince = 0;
            await env.USAGE.put('dev:' + rec.deviceId, JSON.stringify(rec));
          }
          return json({ ok: true, cleared: owners.length }, 200, origin, allowed);
        }
        return json({ ok: true, owners }, 200, origin, allowed);
      }
      if (path === '/admin/key' && request.method === 'POST') {
        const body = await readJson(request);
        if (!(await checkToken(env, body.token))) return json({ ok: false, error: 'bad_token' }, 401, origin, allowed);
        const key = String(body.geminiKey || '').trim();
        if (!/^AIza[0-9A-Za-z_\-]{20,}$/.test(key)) return json({ ok: false, error: 'bad_key_format' }, 400, origin, allowed);
        await env.USAGE.put('secret:gemini', key);
        return json({ ok: true }, 200, origin, allowed);
      }
      if (path === '/admin/codes' && request.method === 'POST') {
        const body = await readJson(request);
        if (!(await checkToken(env, body.token))) return json({ ok: false, error: 'bad_token' }, 401, origin, allowed);
        const level = LEVELS[body.level] ? body.level : 'basic';
        const days = body.level === 'premium' ? Math.max(1, Math.min(365, +body.days || 30)) : 0;
        const count = Math.max(1, Math.min(50, +body.count || 1));
        const maxUses = Math.max(1, Math.min(50, +body.uses || 1));
        const codes = [];
        for (let i = 0; i < count; i++) {
          const code = 'NBRA-' + block(4) + '-' + block(4);
          await env.USAGE.put('code:' + code, JSON.stringify({
            level, grants: LEVELS[level].grants, days, used: 0, uses: 0, maxUses, active: true, createdAt: Date.now(), note: body.note || ''
          }));
          codes.push(code);
        }
        return json({ ok: true, codes }, 200, origin, allowed);
      }
      if (path === '/admin/stats' && request.method === 'GET') {
        if (!(await checkToken(env, url.searchParams.get('token')))) return json({ ok: false, error: 'bad_token' }, 401, origin, allowed);
        const list = await env.USAGE.list({ prefix: 'dev:', limit: 1000 });
        const devices = [];
        for (const k of list.keys.slice(0, 200)) {
          const rec = await env.USAGE.get(k.name, 'json');
          if (rec) devices.push(rec);
        }
        devices.sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
        return json({
          ok: true,
          totalDevices: list.keys.length,
          months: await monthStats(env),
          devices: devices.slice(0, 60)
        }, 200, origin, allowed);
      }
      return json({ ok: false, error: 'not_found' }, 404, origin, allowed);
    } catch (e) {
      return json({ ok: false, error: 'server_error', message: String(e && e.message || e) }, 500, origin, allowed);
    }
  }
};

/* ------------------------------ access ------------------------------ */

async function resolveAccess(env, request, deviceId) {
  const now = Date.now();
  const id = cleanId(deviceId);
  const fp = await fingerprint(request);
  let rec = id ? await env.USAGE.get('dev:' + id, 'json') : null;

  if (!rec) {
    // same browser+network seen before? then it is the same person, not a new trial
    const prior = await env.USAGE.get('fp:' + fp, 'json');
    if (prior && prior.deviceId) {
      rec = await env.USAGE.get('dev:' + prior.deviceId, 'json');
    }
    if (!rec) {
      const cfg = await publicConfig(env);
      rec = {
        deviceId: id || ('anon-' + fp.slice(0, 12)),
        plan: 'trial',
        used: 0,
        trialEndsAt: now + ((cfg.trial && cfg.trial.hours) || TRIAL_HOURS) * 3600e3,
        trialGens: (cfg.trial && cfg.trial.gens) || TRIAL_GENS,
        expiresAt: 0,
        code: '',
        createdAt: now,
        lastSeen: now,
        fp
      };
      await env.USAGE.put('fp:' + fp, JSON.stringify({ deviceId: rec.deviceId, at: now }), { expirationTtl: 60 * 60 * 24 * 400 });
      await env.USAGE.put('dev:' + rec.deviceId, JSON.stringify(rec));
      await bump(env, 'new');
      return shape(rec, now, true);
    }
  }
  rec.lastSeen = now;
  await env.USAGE.put('dev:' + rec.deviceId, JSON.stringify(rec));
  return shape(rec, now, false);
}

function shape(rec, now, fresh) {
  let remaining = 0, unlimited = false, expired = false, reason = '';
  if (rec.plan === 'owner') {
    unlimited = true;
    remaining = -1;
    reason = '';
  } else if (rec.plan === 'premium') {
    unlimited = now < rec.expiresAt;
    expired = !unlimited;
    remaining = unlimited ? -1 : 0;
    if (expired) reason = 'premium_expired';
  } else if (rec.plan === 'trial') {
    const timeLeft = rec.trialEndsAt - now;
    remaining = Math.max(0, (rec.trialGens || TRIAL_GENS) - rec.used);
    if (timeLeft <= 0) { expired = true; remaining = 0; reason = 'trial_time'; }
    else if (remaining <= 0) { expired = true; reason = 'trial_used'; }
  } else {
    remaining = Math.max(0, (rec.grants || 0) - rec.used);
    if (remaining <= 0) { expired = true; reason = 'quota'; }
  }
  return {
    ok: true,
    fresh: !!fresh,
    plan: rec.plan,
    remaining,
    unlimited,
    expired,
    reason,
    trialEndsAt: rec.trialEndsAt || 0,
    expiresAt: rec.expiresAt || 0,
    used: rec.used || 0
  };
}

async function activate(env, request, deviceId, rawCode) {
  const code = String(rawCode || '').trim().toUpperCase();
  const id = cleanId(deviceId);
  const rec = id ? await env.USAGE.get('dev:' + id, 'json') : null;
  if (!rec) return { ok: false, error: 'no_device' };

  const entry = await env.USAGE.get('code:' + code, 'json');
  if (!entry) return { ok: false, error: 'bad_code' };
  if (!entry.active) return { ok: false, error: 'code_disabled' };
  if (entry.maxUses && (entry.uses || 0) >= entry.maxUses && rec.code !== code) {
    return { ok: false, error: 'code_used_up' };
  }

  const now = Date.now();
  rec.code = code;
  rec.used = 0;
  if (entry.level === 'premium') {
    rec.plan = 'premium';
    rec.expiresAt = now + (entry.days || 30) * 864e5;
  } else {
    rec.plan = entry.level;
    rec.grants = entry.grants;
    rec.expiresAt = 0;
  }
  rec.activatedAt = now;
  if (rec.code !== code || entry.uses === undefined) {
    entry.uses = (entry.uses || 0) + (rec.code === code ? 0 : 1);
    await env.USAGE.put('code:' + code, JSON.stringify(entry));
  }
  await env.USAGE.put('dev:' + rec.deviceId, JSON.stringify(rec));
  return Object.assign({ activated: entry.level }, shape(rec, now, false));
}

/* ------------------------------ tts proxy ------------------------------ */

async function proxyTts(env, request, origin, allowed, charge) {
  const body = await readJson(request);
  const access = await resolveAccess(env, request, body.deviceId);
  if (charge && access.expired) {
    return json({ ok: false, error: 'no_access', reason: access.reason, access }, 402, origin, allowed);
  }
  if (!charge) {
    const hour = new Date().toISOString().slice(0, 13);
    const k = 'prev:' + cleanId(body.deviceId) + ':' + hour;
    const n = parseInt((await env.USAGE.get(k)) || '0', 10);
    if (n >= 8) return json({ ok: false, error: 'preview_limit' }, 429, origin, allowed);
    await env.USAGE.put(k, String(n + 1), { expirationTtl: 7200 });
  }
  const key = await getKey(env);
  if (!key) return json({ ok: false, error: 'no_engine_key' }, 503, origin, allowed);

  const turns = Array.isArray(body.turns) ? body.turns.slice(0, 60) : [];
  const speakers = Array.isArray(body.speakers) ? body.speakers.slice(0, 2) : [];
  if (!turns.length || !speakers.length) return json({ ok: false, error: 'empty_request' }, 400, origin, allowed);
  const bytes = turns.reduce((a, t) => a + new TextEncoder().encode(String(t.text || '')).length, 0);
  if (bytes > 4000) return json({ ok: false, error: 'too_long', bytes }, 400, origin, allowed);

  const payload = {
    model: body.model || 'gemini-3.8-flash-tts',
    input: [{
      type: 'user_input',
      content: turns.map((t) => {
        const c = { type: 'text', text: String(t.text || '') };
        const ann = { type: 'speech_metadata' };
        if (t.speaker) ann.speaker = t.speaker;
        if (t.style) ann.style = t.style;
        c.annotations = [ann];
        return c;
      })
    }],
    response_format: { type: 'audio', mime_type: body.mime || 'audio/wav' },
    generation_config: {
      structured_speech_config: speakers.length > 1
        ? { speakers: speakers.map((s) => ({ speaker: s.name, voice: s.voice, ...(s.language ? { language: s.language } : {}) })) }
        : [{ voice: speakers[0].voice, ...(speakers[0].language ? { language: speakers[0].language } : {}) }]
    },
    store: false
  };

  const res = await fetch(GEMINI, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
    body: JSON.stringify(payload)
  });
  const text = await res.text();
  if (!res.ok) {
    let msg = text.slice(0, 400);
    try { const j = JSON.parse(text); msg = (j.error && (j.error.message || j.error.status)) || msg; } catch (e) {}
    return json({ ok: false, error: 'engine', status: res.status, message: msg }, 502, origin, allowed);
  }

  // charge only on success, and only real generations
  if (charge) {
    const rec = await env.USAGE.get('dev:' + cleanId(body.deviceId), 'json');
    if (rec) {
      rec.used = (rec.used || 0) + 1;
      rec.lastSeen = Date.now();
      await env.USAGE.put('dev:' + rec.deviceId, JSON.stringify(rec));
    }
    await bump(env, 'gen');
  }

  let audio = null;
  try {
    const j = JSON.parse(text);
    audio = findAudio(j);
  } catch (e) {}
  if (!audio) return json({ ok: false, error: 'no_audio' }, 502, origin, allowed);

  const after = await resolveAccess(env, request, body.deviceId);
  return json({ ok: true, audio: audio.data, mime: audio.mime, access: after }, 200, origin, allowed);
}

function findAudio(node) {
  let out = null;
  (function walk(n) {
    if (!n || typeof n !== 'object') return;
    if (Array.isArray(n)) { n.forEach(walk); return; }
    if (n.type === 'audio' && (n.data || n.uri)) { out = { data: n.data, mime: n.mime_type || n.mimeType || '' }; return; }
    for (const k in n) walk(n[k]);
  })(node);
  return out;
}

/* ------------------------------ admin auth ------------------------------ */

async function sha256hex(s) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}
function normCode(code) { return String(code || '').trim().toUpperCase().replace(/\s+/g, ''); }
async function adminHash(env) { return await env.USAGE.get('admin:hash'); }
async function adminTokenFor(env, hash) {
  const day = new Date().toISOString().slice(0, 10);
  return 'adm.' + (await hmac(env.CODE_SECRET || 'change-me', hash + '|' + day));
}

/* الكود مش بيتخزن — بنخزن الهاش بس. مفيش أي كود افتراضي شغال. */
async function adminToken(env, code) {
  const stored = await adminHash(env);
  if (!stored) return null;
  const h = await sha256hex(normCode(code));
  if (h !== stored) return null;
  return await adminTokenFor(env, stored);
}

async function checkToken(env, token) {
  if (!token) return false;
  const stored = await adminHash(env);
  if (!stored) return false;
  if (token === await adminTokenFor(env, stored)) return true;
  // tolerate a session that started yesterday
  const y = new Date(Date.now() - 864e5).toISOString().slice(0, 10);
  return token === 'adm.' + (await hmac(env.CODE_SECRET || 'change-me', stored + '|' + y));
}

/* ------------------------------ helpers ------------------------------ */

async function publicConfig(env) {
  const stored = await env.USAGE.get('config:public', 'json');
  return deepMerge(JSON.parse(JSON.stringify(PUBLIC_DEFAULT)), stored || {});
}
function deepMerge(a, b) {
  Object.keys(b || {}).forEach((k) => {
    if (b[k] && typeof b[k] === 'object' && !Array.isArray(b[k])) a[k] = deepMerge(a[k] || {}, b[k]);
    else a[k] = b[k];
  });
  return a;
}

async function markOwner(env, request, deviceId) {
  const id = cleanId(deviceId);
  if (!id) return false;
  const fp = await fingerprint(request);
  let rec = await env.USAGE.get('dev:' + id, 'json');
  if (!rec) {
    const prior = await env.USAGE.get('fp:' + fp, 'json');
    if (prior && prior.deviceId) rec = await env.USAGE.get('dev:' + prior.deviceId, 'json');
  }
  const now = Date.now();
  if (!rec) {
    rec = { deviceId: id, plan: 'owner', used: 0, trialEndsAt: 0, expiresAt: 0, code: '', createdAt: now, lastSeen: now, fp };
  }
  rec.plan = 'owner';
  rec.ownerSince = rec.ownerSince || now;
  rec.lastSeen = now;
  await env.USAGE.put('dev:' + rec.deviceId, JSON.stringify(rec));
  await env.USAGE.put('fp:' + fp, JSON.stringify({ deviceId: rec.deviceId, at: now }), { expirationTtl: 60 * 60 * 24 * 400 });
  return true;
}

async function getKey(env) {
  const stored = await env.USAGE.get('secret:gemini');
  return (stored || env.GEMINI_KEY || '').trim() || '';
}

async function bump(env, kind) {
  const m = new Date().toISOString().slice(0, 7);
  const k = 'stat:' + m + ':' + kind;
  const n = parseInt((await env.USAGE.get(k)) || '0', 10) + 1;
  await env.USAGE.put(k, String(n));
}

async function monthStats(env) {
  const m = new Date().toISOString().slice(0, 7);
  return {
    month: m,
    generations: parseInt((await env.USAGE.get('stat:' + m + ':gen')) || '0', 10),
    newDevices: parseInt((await env.USAGE.get('stat:' + m + ':new')) || '0', 10)
  };
}

function cleanId(id) {
  const s = String(id || '').replace(/[^A-Za-z0-9_\-]/g, '').slice(0, 64);
  return s || '';
}
async function fingerprint(request) {
  const ip = request.headers.get('CF-Connecting-IP') || '';
  const ua = request.headers.get('User-Agent') || '';
  return await hmac(ip + '|' + ua.slice(0, 120), 'nabra-fp');
}
async function hmac(secret, msg) {
  const enc = new TextEncoder();
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', k, enc.encode(msg));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
function block(n) {
  const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let s = '';
  for (let i = 0; i < n; i++) s += A[Math.floor(Math.random() * A.length)];
  return s;
}
async function readJson(request) {
  try { return await request.json(); } catch (e) { return {}; }
}
function corsHeaders(origin, allowed) {
  const ok = allowed.includes(origin) || allowed.includes('*');
  return {
    'Access-Control-Allow-Origin': ok ? (origin || allowed[0]) : allowed[0],
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin'
  };
}
function json(obj, status, origin, allowed) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, corsHeaders(origin, allowed))
  });
}
function preflight(origin, allowed) {
  return new Response(null, { status: 204, headers: corsHeaders(origin, allowed) });
}
