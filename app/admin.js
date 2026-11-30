// The admin page at /admin: OIDC authorization-code login (PKCE, state, nonce) against Keycloak with a confidential
// client, then an encrypted session cookie. Only users whose access token carries the configured client role (by
// default realm-management/manage-users) see or change scores; everyone else gets a login button or "not authorised".
import { createHash, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { createRemoteJWKSet, EncryptJWT, jwtDecrypt, jwtVerify } from 'jose';

const sessionSeconds = 4 * 3600;
const flowSeconds = 600;
const namePattern = /^[A-Z0-9._-]{1,3}$/;
const legacyLabel = 'legacy (no scope)';

const random = () => randomBytes(32).toString('base64url');
const same = (a, b) => typeof a === 'string' && typeof b === 'string' &&
    timingSafeEqual(createHash('sha256').update(a).digest(), createHash('sha256').update(b).digest());
const escape = value => String(value ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);

// A scope is <server>/<organizer>/<event>; the legacy scope '' is its own server with one unnamed event.
export const splitScope = scope => {
    if (!scope) return { server: '', event: '' };
    const parts = scope.split('/');
    return { server: parts.slice(0, -2).join('/'), event: parts.slice(-2).join('/') };
};
const joinScope = (server, event) => server ? `${server}/${event}` : '';

export const formatTime = ms => {
    const minutes = Math.floor(ms / 60000);
    return `${minutes}:${String(Math.floor(ms / 1000) % 60).padStart(2, '0')}.${String(ms % 1000).padStart(3, '0')}`;
};
// Accepts m:ss.mmm (as shown) or plain milliseconds.
export const parseTime = text => {
    const value = String(text ?? '').trim();
    const clock = /^([0-9]{1,2}):([0-5][0-9])\.([0-9]{3})$/.exec(value);
    const ms = clock ? (Number(clock[1]) * 60 + Number(clock[2])) * 1000 + Number(clock[3]) :
        /^[0-9]{1,7}$/.test(value) ? Number(value) : NaN;
    return ms >= 1 && ms <= 5999999 ? ms : undefined;
};
const berlin = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Europe/Berlin', year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
});
export const formatBerlin = seconds => {
    if (seconds === null || seconds === undefined) return '–';
    const part = Object.fromEntries(berlin.formatToParts(new Date(seconds * 1000)).map(p => [p.type, p.value]));
    return `${part.year}-${part.month}-${part.day} ${part.hour}:${part.minute}:${part.second}`;
};

export function createAdmin({ db, now, issuer, clientId, clientSecret, sessionSecret, baseUrl, roleClient, role }) {
    const configured = Boolean(clientId && clientSecret && sessionSecret && sessionSecret.length >= 32 && baseUrl && roleClient && role);
    if (!configured && (clientId || clientSecret || sessionSecret || baseUrl)) {
        console.warn('Admin page disabled: OAUTH_CLIENT_ID, OAUTH_CLIENT_SECRET, APP_BASE_URL and a SESSION_SECRET of at least 32 characters are required');
    }
    const base = configured ? baseUrl.replace(/\/+$/, '') : '';
    const origin = configured ? new URL(base).origin : '';
    const secure = base.startsWith('https:');
    const redirectUri = `${base}/admin/callback`;
    const cookiePrefix = secure ? '__Host-' : '';
    const sessionCookie = `${cookiePrefix}ht_admin`;
    const flowCookie = `${cookiePrefix}ht_admin_flow`;
    const key = configured ? new Uint8Array(hkdfSync('sha256', sessionSecret, 'highscores-hackertours', 'admin cookies', 32)) : undefined;
    const seconds = () => Math.floor(now() / 1000);

    let discovery;
    const provider = () => {
        discovery ??= (async () => {
            const response = await fetch(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(10000) });
            if (!response.ok) throw new Error(`OIDC discovery answered ${response.status}`);
            const document = await response.json();
            if (document.issuer !== issuer) throw new Error('OIDC discovery names another issuer');
            return { ...document, keys: createRemoteJWKSet(new URL(document.jwks_uri)) };
        })().catch(error => { discovery = undefined; throw error; });
        return discovery;
    };

    // Cookies are encrypted (and so authenticated) JWTs; the audience keeps a flow cookie from passing as a session.
    const seal = (payload, purpose, lifetime) => new EncryptJWT(payload).setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
        .setIssuedAt(seconds()).setExpirationTime(seconds() + lifetime).setAudience(purpose).encrypt(key);
    const unseal = async (token, purpose) => {
        if (!token) return undefined;
        try { return (await jwtDecrypt(token, key, { audience: purpose, currentDate: new Date(now()) })).payload; }
        catch { return undefined; }
    };
    const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(pair => {
        const index = pair.indexOf('=');
        return index < 0 ? [pair.trim(), ''] : [pair.slice(0, index).trim(), pair.slice(index + 1).trim()];
    }));
    const cookie = (name, value, maxAge) =>
        `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;

    const page = (res, status, title, body, { nonce = random(), headers = {} } = {}) => {
        res.writeHead(status, {
            'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
            'Content-Security-Policy': `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
            ...headers,
        });
        res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escape(title)} · Hackertours highscores</title><style nonce="${nonce}">
body{font:15px/1.4 system-ui,sans-serif;margin:0 auto;padding:16px;max-width:1100px;color:#111;background:#fff}
@media (prefers-color-scheme:dark){body{color:#eee;background:#111}input,select,button{color:#eee;background:#222;border-color:#555}}
header{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
table{border-collapse:collapse;width:100%;margin-bottom:24px}th,td{text-align:left;padding:4px 6px;border-bottom:1px solid #8884;white-space:nowrap}
td input{width:6em}td.n input{width:3.5em}.wrap{overflow-x:auto}form{display:inline}.notice{padding:8px;border:1px solid #8888}
button,input,select{font:inherit;padding:2px 6px}
</style></head><body>${body}</body></html>`);
    };
    const loginPage = (res, status, message = '') => page(res, status, 'Log in',
        `<h1>Hackertours highscores</h1>${message ? `<p class="notice">${escape(message)}</p>` : ''}<p><a href="/admin/login"><button type="button">Log in</button></a></p>`);
    const logoutForm = session => `<form method="post" action="/admin/logout"><input type="hidden" name="csrf" value="${escape(session.csrf)}"><button>Log out</button></form>`;
    const redirect = (res, location, headers = {}) => {
        res.writeHead(303, { Location: location, 'Cache-Control': 'no-store', ...headers });
        res.end();
    };

    const readForm = async req => {
        if (!/^application\/x-www-form-urlencoded(?:\s*;.*)?$/i.test(req.headers['content-type'] || '')) return undefined;
        const chunks = [];
        let size = 0;
        for await (const chunk of req) {
            size += chunk.length;
            if (size > 4096) return undefined;
            chunks.push(chunk);
        }
        return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
    };
    // Same-site check on top of the session's CSRF token: browsers send Origin with every POST form.
    const sameOrigin = req => {
        if (req.headers.origin !== undefined && req.headers.origin !== origin) return false;
        return !['cross-site', 'same-site'].includes(req.headers['sec-fetch-site']);
    };

    const scopes = db.prepare('SELECT DISTINCT scope FROM scores ORDER BY scope');
    const rowsOf = db.prepare('SELECT id, course, name, ms, platform, achievedAt, submittedAt FROM scores WHERE scope = ? ORDER BY course, ms, achievedAt, id');
    const scopeOf = db.prepare('SELECT scope FROM scores WHERE id = ?');
    const update = db.prepare('UPDATE scores SET name = ?, ms = ? WHERE id = ?');
    const remove = db.prepare('DELETE FROM scores WHERE id = ?');
    const location = (scope, done) => {
        const { server, event } = splitScope(scope);
        const query = new URLSearchParams({ server, event });
        if (done) query.set('done', done);
        return `/admin?${query}`;
    };

    const dashboard = (res, url, session) => {
        const servers = new Map();
        for (const { scope } of scopes.all()) {
            const { server, event } = splitScope(scope);
            if (!servers.has(server)) servers.set(server, []);
            servers.get(server).push(event);
        }
        const wanted = url.searchParams.get('server');
        const server = servers.has(wanted) ? wanted : servers.keys().next().value;
        const events = servers.get(server) || [];
        const event = events.includes(url.searchParams.get('event')) ? url.searchParams.get('event') : events[0];
        const scope = server === undefined ? undefined : joinScope(server, event);
        const nonce = random();
        const option = (value, label, selected) => `<option value="${escape(value)}"${selected ? ' selected' : ''}>${escape(label)}</option>`;
        const done = { updated: 'Score updated.', deleted: 'Score deleted.' }[url.searchParams.get('done')];
        let tables = '';
        if (scope === undefined) tables = '<p>No scores yet.</p>';
        else {
            const courses = new Map();
            for (const row of rowsOf.all(scope)) {
                if (!courses.has(row.course)) courses.set(row.course, []);
                courses.get(row.course).push(row);
            }
            for (const [course, rows] of courses) {
                tables += `<h2>${escape(course)}</h2><div class="wrap"><table><thead><tr><th>Rank</th><th>Name</th><th>Time</th><th>Platform</th>
<th>Achieved (console)</th><th>Submitted (server)</th><th></th></tr></thead><tbody>`;
                rows.forEach((row, index) => {
                    const form = `e-${escape(row.id)}`;
                    tables += `<tr><td>${index + 1}</td>
<td class="n"><input form="${form}" name="name" value="${escape(row.name)}" required maxlength="3" pattern="[A-Za-z0-9._\\-]{1,3}" aria-label="Name"></td>
<td><input form="${form}" name="time" value="${escape(formatTime(row.ms))}" required pattern="[0-9]{1,2}:[0-5][0-9]\\.[0-9]{3}|[0-9]{1,7}" aria-label="Time"></td>
<td>${escape(row.platform)}</td><td>${escape(formatBerlin(row.achievedAt))}</td><td>${escape(formatBerlin(row.submittedAt))}</td>
<td><form id="${form}" method="post" action="/admin/scores"><input type="hidden" name="csrf" value="${escape(session.csrf)}"><input type="hidden" name="id" value="${escape(row.id)}"><input type="hidden" name="action" value="update"><button>Save</button></form>
<form method="post" action="/admin/scores" data-confirm><input type="hidden" name="csrf" value="${escape(session.csrf)}"><input type="hidden" name="id" value="${escape(row.id)}"><input type="hidden" name="action" value="delete"><button>Delete</button></form></td></tr>`;
                });
                tables += '</tbody></table></div>';
            }
        }
        page(res, 200, 'Scores', `<header><h1>Hackertours highscores</h1><span>${escape(session.name)} ${logoutForm(session)}</span></header>
${done ? `<p class="notice">${done}</p>` : ''}
<form method="get" action="/admin"><label>Server <select name="server" data-autosubmit>${[...servers.keys()].map(value => option(value, value || legacyLabel, value === server)).join('')}</select></label>
<label>Event <select name="event" data-autosubmit>${events.map(value => option(value, value || '–', value === event)).join('')}</select></label>
<button>Show</button></form>
<p>Times in Europe/Berlin. Achieved is the console's clock; submitted is when the server received the score.</p>
${tables}
<script nonce="${nonce}">
for (const s of document.querySelectorAll('select[data-autosubmit]')) s.addEventListener('change', () => s.form.requestSubmit());
for (const f of document.querySelectorAll('form[data-confirm]')) f.addEventListener('submit', e => { if (!confirm('Delete this score?')) e.preventDefault(); });
</script>`, { nonce });
    };

    const callback = async (req, res, url) => {
        const clear = cookie(flowCookie, '', 0);
        const flow = await unseal(cookies(req)[flowCookie], 'flow');
        const fail = (status, message) => {
            res.setHeader('Set-Cookie', clear);
            loginPage(res, status, message);
        };
        if (!flow) return fail(400, 'The login expired. Please try again.');
        if (!same(url.searchParams.get('state'), flow.state)) return fail(400, 'The login could not be verified. Please try again.');
        if (url.searchParams.has('error') || !url.searchParams.get('code')) return fail(401, 'The login failed.');
        let id, access;
        try {
            const oidc = await provider();
            const response = await fetch(oidc.token_endpoint, {
                method: 'POST', signal: AbortSignal.timeout(10000),
                headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
                body: new URLSearchParams({
                    grant_type: 'authorization_code', code: url.searchParams.get('code'), redirect_uri: redirectUri,
                    client_id: clientId, client_secret: clientSecret, code_verifier: flow.verifier,
                }),
            });
            if (!response.ok) throw new Error(`token endpoint answered ${response.status}`);
            const tokens = await response.json();
            const options = { issuer, algorithms: ['RS256'], currentDate: new Date(now()) };
            ({ payload: id } = await jwtVerify(String(tokens.id_token), oidc.keys, { ...options, audience: clientId, requiredClaims: ['sub', 'iat', 'exp', 'nonce'] }));
            if (!same(id.nonce, flow.nonce) || (id.azp !== undefined && id.azp !== clientId)) throw new Error('id_token nonce or azp mismatch');
            ({ payload: access } = await jwtVerify(String(tokens.access_token), oidc.keys, { ...options, requiredClaims: ['sub', 'exp'] }));
            if (access.azp !== clientId || access.sub !== id.sub) throw new Error('access token belongs to another client or user');
        } catch (error) {
            console.warn(`Admin login failed: ${error.message}`);
            return fail(401, 'The login failed.');
        }
        const roles = access.resource_access?.[roleClient]?.roles;
        const session = await seal({
            sub: id.sub, name: String(id.preferred_username || id.email || id.sub),
            admin: Array.isArray(roles) && roles.includes(role), csrf: random(),
        }, 'session', sessionSeconds);
        redirect(res, '/admin', { 'Set-Cookie': [clear, cookie(sessionCookie, session, sessionSeconds)] });
    };

    const changeScore = async (req, res, session) => {
        const form = await readForm(req);
        if (!form) return page(res, 400, 'Bad request', '<p>Invalid form.</p><p><a href="/admin">Back</a></p>');
        if (!sameOrigin(req) || !same(form.get('csrf'), session.csrf)) {
            return page(res, 403, 'Forbidden', '<p>The form expired or came from another site. Reload the page and try again.</p><p><a href="/admin">Back</a></p>');
        }
        const id = form.get('id') || '';
        const stored = scopeOf.get(id);
        if (!stored) return page(res, 404, 'Not found', '<p>That score no longer exists.</p><p><a href="/admin">Back</a></p>');
        if (form.get('action') === 'delete') {
            remove.run(id);
            return redirect(res, location(stored.scope, 'deleted'));
        }
        const name = (form.get('name') || '').trim().toUpperCase();
        const ms = parseTime(form.get('time'));
        if (form.get('action') !== 'update' || !namePattern.test(name) || ms === undefined) {
            return page(res, 400, 'Bad request', `<p>Names are 1–3 of A–Z, 0–9, ".", "_" and "-"; times are m:ss.mmm between 0:00.001 and 99:59.999.</p><p><a href="${escape(location(stored.scope))}">Back</a></p>`);
        }
        update.run(name, ms, id);
        redirect(res, location(stored.scope, 'updated'));
    };

    return async (req, res, url) => {
        if (!configured) return page(res, 503, 'Unavailable', '<p>The admin login is not configured.</p>');
        const path = url.pathname;
        if (req.method === 'GET' && path === '/admin/login') {
            let oidc;
            try { oidc = await provider(); }
            catch (error) {
                console.warn(`Admin login unavailable: ${error.message}`);
                return loginPage(res, 502, 'The login service is unreachable. Please try again later.');
            }
            const flow = { state: random(), nonce: random(), verifier: random() };
            const target = new URL(oidc.authorization_endpoint);
            for (const [name, value] of Object.entries({
                response_type: 'code', client_id: clientId, redirect_uri: redirectUri, scope: 'openid profile',
                state: flow.state, nonce: flow.nonce, code_challenge_method: 'S256',
                code_challenge: createHash('sha256').update(flow.verifier).digest('base64url'),
            })) target.searchParams.set(name, value);
            res.writeHead(302, { Location: target.href, 'Cache-Control': 'no-store', 'Set-Cookie': cookie(flowCookie, await seal(flow, 'flow', flowSeconds), flowSeconds) });
            return res.end();
        }
        if (req.method === 'GET' && path === '/admin/callback') return callback(req, res, url);
        const session = await unseal(cookies(req)[sessionCookie], 'session');
        if (req.method === 'POST' && path === '/admin/logout') {
            const form = await readForm(req);
            if (session && (!form || !sameOrigin(req) || !same(form.get('csrf'), session.csrf))) {
                return page(res, 403, 'Forbidden', '<p>The form expired or came from another site.</p><p><a href="/admin">Back</a></p>');
            }
            return redirect(res, '/admin', { 'Set-Cookie': cookie(sessionCookie, '', 0) });
        }
        if (req.method === 'GET' && path === '/admin') {
            if (!session) return loginPage(res, 200);
            if (!session.admin) {
                return page(res, 403, 'Not authorised', `<h1>Not authorised</h1><p>${escape(session.name)} may not manage highscores.</p>${logoutForm(session)}`);
            }
            return dashboard(res, url, session);
        }
        if (req.method === 'POST' && path === '/admin/scores') {
            if (!session) return loginPage(res, 401, 'Please log in.');
            if (!session.admin) return page(res, 403, 'Not authorised', '<h1>Not authorised</h1>');
            return changeScore(req, res, session);
        }
        page(res, 404, 'Not found', '<p>Not found.</p><p><a href="/admin">Back</a></p>');
    };
}
