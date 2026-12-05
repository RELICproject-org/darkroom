// Device registry: who may use this vault. Tokens are shown once, stored only as fingerprints,
// and revocation takes effect on the very next request.
'use strict';
const T = require('./tokens');

const NAME_RE = /^[A-Za-z0-9 ._-]{1,40}$/;

function createDevices(db, now) {
  now = now || Date.now;
  const q = {
    insert: db.prepare('INSERT INTO devices (id, name, role, token_hash, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?)'),
    byHash: db.prepare('SELECT * FROM devices WHERE token_hash = ?'),
    byId: db.prepare('SELECT * FROM devices WHERE id = ?'),
    list: db.prepare('SELECT id, name, role, created_at, created_by, last_seen_at, revoked_at FROM devices ORDER BY created_at'),
    seen: db.prepare('UPDATE devices SET last_seen_at = ? WHERE id = ?'),
    revoke: db.prepare('UPDATE devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL'),
    leads: db.prepare("SELECT COUNT(*) AS n FROM devices WHERE role = 'lead' AND revoked_at IS NULL")
  };
  return {
    register(name, role, createdBy) {
      name = String(name || '').trim();
      if (!NAME_RE.test(name)) { const e = new Error('Device names: 1-40 letters, numbers, spaces, dots, dashes. Keep them neutral (no real names).'); e.statusCode = 400; e.expose = true; throw e; }
      if (role !== 'lead' && role !== 'member') { const e = new Error('Role must be lead or member.'); e.statusCode = 400; e.expose = true; throw e; }
      const id = T.newId(), token = T.newToken();
      q.insert.run(id, name, role, T.fingerprint(token), now(), createdBy || null);
      return { id, name, role, token }; // the token is returned ONCE and never stored
    },
    authenticate(token) {
      if (!T.looksLikeToken(token)) return null;
      const d = q.byHash.get(T.fingerprint(token));
      if (!d || d.revoked_at) return null;
      q.seen.run(now(), d.id);
      return { id: d.id, name: d.name, role: d.role };
    },
    list() { return q.list.all(); },
    revoke(id) {
      const d = q.byId.get(String(id));
      if (!d) { const e = new Error('No such device.'); e.statusCode = 404; e.expose = true; throw e; }
      if (d.role === 'lead' && !d.revoked_at && q.leads.get().n <= 1) { const e = new Error('Refusing to revoke the last team-lead device; register another lead first.'); e.statusCode = 409; e.expose = true; throw e; }
      q.revoke.run(now(), d.id);
      return true;
    },
    count() { return q.list.all().length; }
  };
}

// Fastify routes. Every /api route except /api/health requires a valid device token.
function registerRoutes(app, devices) {
  app.addHook('onRequest', async (req, reply) => {
    const url = req.url.split('?')[0];
    if (!url.startsWith('/api/') || url === '/api/health') return;
    const m = /^Bearer (\S+)$/.exec(req.headers.authorization || '');
    const dev = m ? devices.authenticate(m[1]) : null;
    if (!dev) return reply.code(401).send({ error: 'unauthorized' });
    req.device = dev;
  });
  const leadOnly = async (req, reply) => { if (!req.device || req.device.role !== 'lead') return reply.code(403).send({ error: 'team_lead_only' }); };

  app.get('/api/me', async (req) => ({ id: req.device.id, name: req.device.name, role: req.device.role }));
  app.get('/api/devices', { preHandler: leadOnly }, async () => ({ devices: devices.list() }));
  app.post('/api/devices/register', { preHandler: leadOnly }, async (req, reply) => {
    const b = req.body || {};
    const r = devices.register(b.name, b.role || 'member', req.device.id);
    reply.code(201); return r;
  });
  app.delete('/api/devices/:id', { preHandler: leadOnly }, async (req) => { devices.revoke(req.params.id); return { revoked: true }; });
}

module.exports = { createDevices, registerRoutes };
