// The admin page at /admin: OIDC authorization-code login (PKCE, state, nonce) against Keycloak with a confidential
// client, then an encrypted session cookie. Only users whose access token carries the configured client role (by
// default realm-management/manage-users) see or change scores and Gleis maps; everyone else gets a login button or
// "not authorised".
import { createHash, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns/promises';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP } from 'node:net';
import { createRemoteJWKSet, EncryptJWT, jwtDecrypt, jwtVerify } from 'jose';

const sessionSeconds = 4 * 3600;
const flowSeconds = 600;
const namePattern = /^[A-Z0-9._-]{1,3}$/;
const legacyLabel = 'legacy (no scope)';
const eventPattern = /^[a-z0-9_-]{1,31}$/;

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

// Tour titles for the Gleis overview come from the shop's public pretix widget. The URL is built from a scope that
// consoles reported, so the lookup only runs for scopes in the database and only reaches public https hosts on the
// default port: no IP literals or local names, and every resolved address must be public. The connection uses exactly
// the addresses that were checked (no second DNS answer), follows no redirects, and is bounded in time and size.
const blocked = new BlockList();
for (const [network, prefix] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
    ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
    ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]]) blocked.addSubnet(network, prefix, 'ipv4');
// IPv4-mapped IPv6 addresses are unpacked below: a BlockList rule for ::ffff:0:0/96 would match every IPv4 address.
for (const [network, prefix] of [['::', 127], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64],
    ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]]) blocked.addSubnet(network, prefix, 'ipv6');
const ipv6Words = address => {
    let text = address.toLowerCase();
    const quad = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(text);
    if (quad) text = text.slice(0, quad.index) + [(quad[1] << 8) | quad[2], (quad[3] << 8) | quad[4]].map(n => n.toString(16)).join(':');
    const [head, tail] = text.split('::');
    const words = part => part ? part.split(':').map(word => parseInt(word, 16)) : [];
    const left = words(head);
    const right = tail === undefined ? [] : words(tail);
    return [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
};
export const publicAddress = address => {
    const version = isIP(address);
    if (version === 4) return !blocked.check(address, 'ipv4');
    if (version !== 6) return false;
    const words = ipv6Words(address);
    if (words.slice(0, 5).every(word => word === 0) && words[5] === 0xffff) {
        return publicAddress([words[6] >> 8, words[6] & 255, words[7] >> 8, words[7] & 255].join('.'));
    }
    return !blocked.check(address, 'ipv6');
};
const titleTtl = 600000;
const failureTtl = 60000;
const titleNames = { series: 'event series', single: 'single event' };

// Returns the widget URL of a scope, or throws with the reason it is not looked up.
export const widgetUrl = (scope, testOrigins = {}) => {
    const [authority, ...path] = scope.split('/');
    if (path.length < 2 || path.some(segment => segment === '.' || segment === '..')) throw new Error('the scope names no shop path');
    const suffix = `/${path.join('/')}/widget/product_list?style=list&lang=de`;
    if (Object.hasOwn(testOrigins, authority)) return { url: new URL(`${testOrigins[authority]}${suffix}`), test: true };
    let url;
    try { url = new URL(`https://${authority}${suffix}`); } catch { throw new Error('the scope names no valid host'); }
    const host = url.hostname;
    if (isIP(host.replace(/^\[|\]$/g, ''))) throw new Error(`${host} is an IP address, not a shop's host name`);
    if (url.port) throw new Error('only shops on the default https port are looked up');
    if (!host.includes('.') || host === 'localhost' || /\.(?:localhost|local|internal|lan|home\.arpa|invalid|test)$/.test(host)) {
        throw new Error(`${host} is not a public host name`);
    }
    return { url, test: false };
};

export function createTitleLookup({ now, knownScope, resolver = dnsLookup, testOrigins = {}, timeout = 5000, maxBytes = 1048576 }) {
    const cache = new Map();
    // net.connect's lookup hook: resolve once, refuse if any address is private, and connect to the checked addresses.
    const guardedLookup = (hostname, options, callback) => {
        Promise.resolve().then(() => resolver(hostname, { all: true })).then(addresses => {
            if (!Array.isArray(addresses) || !addresses.length) throw new Error(`${hostname} does not resolve`);
            if (!addresses.every(({ address }) => publicAddress(address))) {
                throw new Error(`${hostname} resolves to a private or reserved address`);
            }
            const wanted = options?.family === 4 || options?.family === 6 ? addresses.filter(a => a.family === options.family) : addresses;
            if (!wanted.length) throw new Error(`${hostname} has no address of the wanted family`);
            if (options?.all) callback(null, wanted);
            else callback(null, wanted[0].address, wanted[0].family);
        }).catch(error => callback(error));
    };
    const getJson = (url, test, signal) => new Promise((resolve, reject) => {
        let settled = false;
        const finish = (error, value) => {
            if (settled) return;
            settled = true;
            if (error) { request.destroy(); reject(error); } else resolve(value);
        };
        const request = (test ? httpRequest : httpsRequest)(url, {
            method: 'GET', signal, headers: { Accept: 'application/json', 'User-Agent': 'hackertours-highscores-admin' },
            ...(test ? {} : { lookup: guardedLookup }),
        }, response => {
            if (response.statusCode !== 200) {
                response.resume();
                return finish(new Error(`the shop answered HTTP ${response.statusCode}`));
            }
            if (Number(response.headers['content-length']) > maxBytes) return finish(new Error('the shop\'s answer is too large'));
            const chunks = [];
            let size = 0;
            response.on('data', chunk => {
                size += chunk.length;
                if (size > maxBytes) finish(new Error('the shop\'s answer is too large'));
                else chunks.push(chunk);
            });
            response.on('end', () => {
                try { finish(undefined, JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
                catch { finish(new Error('the shop sent no valid JSON')); }
            });
            response.on('error', error => finish(error));
        });
        request.on('error', error => finish(signal.aborted ? new Error('the shop did not answer in time') : error));
        request.end();
    });
    const load = async scope => {
        const { url, test } = widgetUrl(scope, testOrigins);
        const signal = AbortSignal.timeout(timeout);
        const titles = new Map();
        const first = await getJson(url, test, signal);
        if (Array.isArray(first?.events)) {
            // An event series: one entry per date, keyed by subevent id; up to 10 pages.
            let page = first;
            for (let number = 1; ; number++) {
                for (const entry of Array.isArray(page?.events) ? page.events : []) {
                    if (Number.isSafeInteger(entry?.subevent) && typeof entry.name === 'string') {
                        titles.set(entry.subevent, entry.name.replace(/: (?:Tag|Day) [0-9]+, [0-9]{1,2}:[0-9]{2}(?= \(|$)/, ''));
                    }
                }
                if (!page?.has_more_events || number >= 10) break;
                const next = new URL(url);
                next.searchParams.set('page', String(number + 1));
                page = await getJson(next, test, signal);
            }
            return { titles, kind: 'series' };
        }
        if (Array.isArray(first?.items_by_category)) {
            for (const category of first.items_by_category) {
                for (const item of Array.isArray(category?.items) ? category.items : []) {
                    if (Number.isSafeInteger(item?.id) && typeof item.name === 'string') titles.set(item.id, item.name);
                }
            }
            return { titles, kind: 'single' };
        }
        throw new Error('the shop\'s answer lists neither dates nor products');
    };
    // Resolves to { titles: Map(id → title), kind?, error? }; never rejects.
    return scope => {
        if (!scope) return Promise.resolve({ titles: new Map(), error: 'the legacy scope names no shop' });
        if (!knownScope(scope)) return Promise.resolve({ titles: new Map(), error: 'unknown scope' });
        const cached = cache.get(scope);
        if (cached && cached.expires > now()) return cached.result;
        if (cache.size >= 200) cache.delete(cache.keys().next().value);
        const result = load(scope).then(value => value, error => ({ titles: new Map(), error: error.message || 'the lookup failed' }));
        const entry = { expires: Infinity, result };
        cache.set(scope, entry);
        result.then(value => { entry.expires = now() + (value.error ? failureTtl : titleTtl); });
        return result;
    };
}

const utcDay = new Intl.DateTimeFormat('en-GB', { timeZone: 'UTC', weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' });
// startsAt is the consoles' local wall-clock time in seconds, so it is shown as UTC, i.e. exactly as the shop lists it.
export const wallClockDay = seconds => utcDay.format(new Date(seconds * 1000));
export const wallClockTime = seconds => new Date(seconds * 1000).toISOString().slice(11, 16);

export function createAdmin({
    db, now, issuer, clientId, clientSecret, sessionSecret, baseUrl, roleClient, role, validScope,
    widgetResolver, widgetTestOrigins,
}) {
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
            'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY',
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
nav.tabs{margin:12px 0;display:flex;gap:16px}nav.tabs a[aria-current]{font-weight:700;text-decoration:none}
.gleis{display:inline-block;min-width:4.5em;padding:2px 8px;border-radius:4px;font-weight:700;color:#fff;background:#0b5394;text-align:center}
.gleis.g2{background:#a0410d}.gleis.gx{background:#555}.warn{font-size:13px;color:#a0410d}
.board{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px;margin-bottom:12px}
.board section{border:1px solid #8888;border-radius:6px;padding:8px}.board h4{margin:0 0 6px}
.board ol{list-style:none;margin:0;padding:0}.board li{padding:2px 0;border-bottom:1px solid #8883}.board time{font-weight:700;margin-right:8px}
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

    const scopes = db.prepare('SELECT scope FROM scores UNION SELECT scope FROM tracks ORDER BY scope');
    const knownScope = db.prepare('SELECT 1 AS known FROM scores WHERE scope = ? UNION ALL SELECT 1 FROM tracks WHERE scope = ? LIMIT 1');
    const tracksOf = db.prepare('SELECT event, itemId, startsAt, gleis, platform, assignedAt FROM tracks WHERE scope = ? ORDER BY event, startsAt, gleis, itemId');
    const removeTrack = db.prepare('DELETE FROM tracks WHERE scope = ? AND event = ? AND itemId = ?');
    const removeMap = db.prepare('DELETE FROM tracks WHERE scope = ? AND event = ?');
    const titlesOf = createTitleLookup({
        now, knownScope: scope => Boolean(knownScope.get(scope, scope)), resolver: widgetResolver, testOrigins: widgetTestOrigins,
    });
    const rowsOf = db.prepare('SELECT id, course, name, ms, platform, achievedAt, submittedAt FROM scores WHERE scope = ? ORDER BY course, ms, achievedAt, id');
    const scopeOf = db.prepare('SELECT scope FROM scores WHERE id = ?');
    const update = db.prepare('UPDATE scores SET name = ?, ms = ? WHERE id = ?');
    const remove = db.prepare('DELETE FROM scores WHERE id = ?');
    const location = (scope, done, view) => {
        const { server, event } = splitScope(scope);
        const query = new URLSearchParams({ server, event });
        if (view === 'gleise') query.set('view', view);
        if (done) query.set('done', done);
        return `/admin?${query}`;
    };

    const hidden = (name, value) => `<input type="hidden" name="${name}" value="${escape(value)}">`;
    const scoreTables = (scope, session) => {
        const courses = new Map();
        for (const row of rowsOf.all(scope)) {
            if (!courses.has(row.course)) courses.set(row.course, []);
            courses.get(row.course).push(row);
        }
        if (!courses.size) return '<p>No scores for this event.</p>';
        let tables = '';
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
        return tables;
    };
    const badge = gleis => `<span class="gleis ${gleis === 1 || gleis === 2 ? `g${gleis}` : 'gx'}">Gleis ${escape(gleis)}</span>`;
    const regleisWarning = 'A deleted tour gets a new Gleis at the next console report (PUT), which may differ from the one on the boards.';
    // The Gleis overview: per Gleis map (tracks event) and day, a departure board per Gleis and a table of every tour.
    const gleisTables = async (scope, session) => {
        const rows = tracksOf.all(scope);
        if (!rows.length) return '<p>No Gleis map for this event yet.</p>';
        const lookup = await titlesOf(scope);
        const title = id => lookup.titles.get(id);
        const note = lookup.error ? `<p class="notice">Tour titles unavailable (${escape(lookup.error)}); showing tour ids only.</p>` :
            `<p>Titles from the shop's public ${titleNames[lookup.kind]} listing (cached for 10 minutes).</p>`;
        const maps = new Map();
        for (const row of rows) {
            if (!maps.has(row.event)) maps.set(row.event, []);
            maps.get(row.event).push(row);
        }
        const form = (fields, label, confirmText) => `<form method="post" action="/admin/tracks" data-confirm="${escape(confirmText)}">${hidden('csrf', session.csrf)}${hidden('scope', scope)}${Object.entries(fields).map(([name, value]) => hidden(name, value)).join('')}<button>${label}</button></form>`;
        let html = `<p>Start times are the shop's local times as the consoles report them; assigned is Europe/Berlin.</p>${note}`;
        for (const [event, tours] of maps) {
            html += `<h2>Gleis map <code>${escape(event)}</code> (${tours.length} tours)</h2>
<p>${form({ event, action: 'delete-map' }, 'Delete the whole Gleis map', `Delete every Gleis assignment of ${event}? ${regleisWarning}`)} <span class="warn">${escape(regleisWarning)}</span></p>`;
            const days = new Map();
            for (const tour of tours) {
                const day = wallClockDay(tour.startsAt);
                if (!days.has(day)) days.set(day, []);
                days.get(day).push(tour);
            }
            for (const [day, list] of days) {
                const used = [...new Set([1, 2, ...list.map(tour => tour.gleis)])].sort((a, b) => a - b);
                html += `<h3>${escape(day)}</h3><div class="board">${used.map(gleis => `<section><h4>${badge(gleis)}</h4><ol>${list.filter(tour => tour.gleis === gleis)
                    .map(tour => `<li title="Tour id ${escape(tour.itemId)}"><time>${wallClockTime(tour.startsAt)}</time>${escape(title(tour.itemId) ?? `#${tour.itemId}`)}</li>`).join('') || '<li>–</li>'}</ol></section>`).join('')}</div>
<div class="wrap"><table><thead><tr><th>Start</th><th>Tour</th><th>Gleis</th><th>Reported by</th><th>Assigned (Berlin)</th><th></th></tr></thead><tbody>`;
                for (const tour of list) {
                    html += `<tr><td>${wallClockTime(tour.startsAt)}</td><td title="Tour id ${escape(tour.itemId)}">${escape(title(tour.itemId) ?? `#${tour.itemId}`)}</td><td>${badge(tour.gleis)}</td>
<td>${escape(tour.platform)}</td><td>${escape(formatBerlin(tour.assignedAt))}</td><td>${form({ event, id: tour.itemId, action: 'delete' }, 'Delete', `Delete the Gleis of tour ${tour.itemId}? ${regleisWarning}`)}</td></tr>`;
                }
                html += '</tbody></table></div>';
            }
        }
        return html;
    };

    const dashboard = async (res, url, session) => {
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
        const view = url.searchParams.get('view') === 'gleise' ? 'gleise' : 'scores';
        const nonce = random();
        const option = (value, label, selected) => `<option value="${escape(value)}"${selected ? ' selected' : ''}>${escape(label)}</option>`;
        const done = {
            updated: 'Score updated.', deleted: 'Score deleted.',
            'tour-deleted': 'Gleis assignment deleted.', 'map-deleted': 'Gleis map deleted.',
        }[url.searchParams.get('done')];
        let content;
        if (scope === undefined) content = '<p>No scores or Gleis maps yet.</p>';
        else content = view === 'gleise' ? await gleisTables(scope, session) : scoreTables(scope, session);
        const tab = (name, label) => `<a href="${escape(location(scope ?? '', '', name))}"${view === name ? ' aria-current="page"' : ''}>${label}</a>`;
        page(res, 200, view === 'gleise' ? 'Gleise' : 'Scores', `<header><h1>Hackertours highscores</h1><span>${escape(session.name)} ${logoutForm(session)}</span></header>
${done ? `<p class="notice">${done}</p>` : ''}
<form method="get" action="/admin"><label>Server <select name="server" data-autosubmit>${[...servers.keys()].map(value => option(value, value || legacyLabel, value === server)).join('')}</select></label>
<label>Event <select name="event" data-autosubmit>${events.map(value => option(value, value || '–', value === event)).join('')}</select></label>
${view === 'gleise' ? hidden('view', view) : ''}<button>Show</button></form>
<nav class="tabs">${tab('scores', 'Scores')}${tab('gleise', 'Gleise')}</nav>
${view === 'gleise' ? '' : '<p>Times in Europe/Berlin. Achieved is the console\'s clock; submitted is when the server received the score.</p>'}
${content}
<script nonce="${nonce}">
for (const s of document.querySelectorAll('select[data-autosubmit]')) s.addEventListener('change', () => s.form.requestSubmit());
for (const f of document.querySelectorAll('form[data-confirm]')) f.addEventListener('submit', e => { if (!confirm(f.dataset.confirm || 'Delete this score?')) e.preventDefault(); });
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

    const changeTracks = async (req, res, session) => {
        const form = await readForm(req);
        if (!form) return page(res, 400, 'Bad request', '<p>Invalid form.</p><p><a href="/admin">Back</a></p>');
        if (!sameOrigin(req) || !same(form.get('csrf'), session.csrf)) {
            return page(res, 403, 'Forbidden', '<p>The form expired or came from another site. Reload the page and try again.</p><p><a href="/admin">Back</a></p>');
        }
        const scope = form.get('scope') ?? '';
        const event = form.get('event') || '';
        const id = form.get('id') || '';
        const action = form.get('action');
        if ((scope !== '' && !validScope(scope)) || !eventPattern.test(event) ||
            !(action === 'delete-map' || (action === 'delete' && /^[0-9]{1,15}$/.test(id)))) {
            return page(res, 400, 'Bad request', '<p>Invalid Gleis change.</p><p><a href="/admin">Back</a></p>');
        }
        const { changes } = action === 'delete' ? removeTrack.run(scope, event, Number(id)) : removeMap.run(scope, event);
        if (!changes) return page(res, 404, 'Not found', `<p>That Gleis assignment no longer exists.</p><p><a href="${escape(location(scope, '', 'gleise'))}">Back</a></p>`);
        redirect(res, location(scope, action === 'delete' ? 'tour-deleted' : 'map-deleted', 'gleise'));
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
            return await dashboard(res, url, session);
        }
        if (req.method === 'POST' && (path === '/admin/scores' || path === '/admin/tracks')) {
            if (!session) return loginPage(res, 401, 'Please log in.');
            if (!session.admin) return page(res, 403, 'Not authorised', '<h1>Not authorised</h1>');
            return path === '/admin/scores' ? changeScore(req, res, session) : changeTracks(req, res, session);
        }
        page(res, 404, 'Not found', '<p>Not found.</p><p><a href="/admin">Back</a></p>');
    };
}
