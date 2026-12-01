import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { openapi } from './openapi.js';
import { createAdmin, createTitleLookup } from './admin.js';
import { createHub, defaultHubApiUrl, defaultHubMediaOrigin, resolveBadge, tourKey } from './hub.js';

const coursePattern = /^[a-z0-9_-]{1,31}$/;
// A pretix shop + event: <host>[:<port>][<path prefix>]/<organizer>/<event>. Requests without one use the legacy scope ''.
const scopePattern = /^[a-z0-9.-]+(?::[0-9]{1,5})?(?:\/[a-z0-9._~-]+)*\/[a-z0-9._-]+\/[a-z0-9._-]+$/;
export const validScope = scope => typeof scope === 'string' && scope.length <= 200 && scopePattern.test(scope);
const idPattern = /^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i;
const earliestAchievement = 1577836800; // 2020-01-01, well before either console port.
const latestDeparture = 4102444800; // 2100-01-01; tour start times are the consoles' local wall-clock seconds.
const maxTours = 300;
// The 3DS's clock has no time zone: it runs on local time, so its scores arrive up to 14 hours (the furthest zone,
// UTC+14) ahead of the server's clock. submittedAt is the server's own time.
const latestClockAhead = 14 * 3600 + 300;
const gleise = [1, 2];
const departureWindow = 15 * 60; // a board shows a tour until 15 minutes after its start

export function createApp({
    databasePath = process.env.DATABASE_PATH || '/data/scores.sqlite',
    issuer = process.env.OAUTH_URL || 'https://sso.by.vincent.mahn.ke/realms/sso.by.vincent.mahn.ke',
    console3ds = process.env.OAUTH_CONSOLE_3DS_CLIENT_ID,
    consoleXbox = process.env.OAUTH_CONSOLE_XBOX_CLIENT_ID,
    consoleSwitch = process.env.OAUTH_CONSOLE_SWITCH_CLIENT_ID,
    consoleGba = process.env.OAUTH_CONSOLE_GBA_CLIENT_ID,
    jwks,
    // The admin page's OIDC login (a confidential client of the same realm unless oidcIssuer says otherwise).
    oidcIssuer = issuer,
    oidcClientId = process.env.OAUTH_CLIENT_ID,
    oidcClientSecret = process.env.OAUTH_CLIENT_SECRET,
    sessionSecret = process.env.SESSION_SECRET,
    appBaseUrl = process.env.APP_BASE_URL,
    adminRoleClient = process.env.ADMIN_ROLE_CLIENT || 'realm-management',
    adminRole = process.env.ADMIN_ROLE || 'manage-users',
    // The admin page's tour title lookup: the DNS resolver (dns.promises.lookup signature), and for tests only, plain-http
    // origins that stand in for shop hosts ({ 'shop.example': 'http://127.0.0.1:8080' }) and skip the public-host checks.
    widgetResolver,
    widgetTestOrigins = {},
    // CCC hub badges (optional): the API base, a read token and the Hackertours assembly (id or slug). Without the token
    // and the assembly the badge features are off. hubMediaOrigin is the host of the hub's images (the admin page's CSP).
    hubApiUrl = process.env.HUB_API_URL || defaultHubApiUrl,
    hubToken = process.env.HUB_API_TOKEN,
    hubAssembly = process.env.HUB_ASSEMBLY,
    hubMediaOrigin = process.env.HUB_MEDIA_ORIGIN || defaultHubMediaOrigin,
    now = () => Date.now(),
    rateLimit = 60,
} = {}) {
    if (!console3ds || !consoleXbox || console3ds === consoleXbox) {
        throw new Error('Two distinct OAUTH_CONSOLE_3DS_CLIENT_ID and OAUTH_CONSOLE_XBOX_CLIENT_ID values are required');
    }
    // Optional until every deployment has the Switch's service account; when set it must be a client of its own.
    if (consoleSwitch && (consoleSwitch === console3ds || consoleSwitch === consoleXbox)) {
        throw new Error('OAUTH_CONSOLE_SWITCH_CLIENT_ID must differ from the 3DS and Xbox client ids');
    }
    // The GBA's link server submits for the GBA (it has no network of its own); optional like the Switch's.
    if (consoleGba && [console3ds, consoleXbox, consoleSwitch].includes(consoleGba)) {
        throw new Error('OAUTH_CONSOLE_GBA_CLIENT_ID must differ from the other consoles\' client ids');
    }
    const keys = jwks || createRemoteJWKSet(new URL(`${issuer.replace(/\/$/, '')}/protocol/openid-connect/certs`));
    const clients = new Map([[console3ds, '3ds'], [consoleXbox, 'xbox']]);
    if (consoleSwitch) clients.set(consoleSwitch, 'switch');
    if (consoleGba) clients.set(consoleGba, 'gba');
    const db = new DatabaseSync(databasePath);
    migrate(db);
    const insert = db.prepare('INSERT INTO scores (id, scope, course, name, ms, platform, achievedAt, submittedAt) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    const byId = db.prepare('SELECT id, scope, course, name, ms, platform, achievedAt, submittedAt FROM scores WHERE id = ?');
    const ranking = db.prepare('SELECT name, ms, platform, achievedAt, submittedAt FROM scores WHERE scope = ? AND course = ? ORDER BY ms, achievedAt, id LIMIT ?');
    const courses = db.prepare('SELECT course, COUNT(*) AS count, MIN(ms) AS bestMs FROM scores WHERE scope = ? GROUP BY course ORDER BY course');
    const knownScope = db.prepare('SELECT 1 AS known FROM scores WHERE scope = ? UNION ALL SELECT 1 FROM tracks WHERE scope = ? LIMIT 1');
    const titlesOf = createTitleLookup({
        now, knownScope: scope => Boolean(knownScope.get(scope, scope)), resolver: widgetResolver, testOrigins: widgetTestOrigins,
    });
    const hub = createHub({ apiUrl: hubApiUrl, token: hubToken, assembly: hubAssembly, mediaOrigin: hubMediaOrigin, now });
    if (!hub.enabled && (hubToken || hubAssembly)) console.warn('Hub badges disabled: HUB_API_TOKEN and HUB_ASSEMBLY are both required');
    const admin = createAdmin({
        db, now, issuer: oidcIssuer, clientId: oidcClientId, clientSecret: oidcClientSecret, sessionSecret,
        baseUrl: appBaseUrl, roleClient: adminRoleClient, role: adminRole, validScope, titlesOf, hub,
    });
    const buckets = new Map();
    const send = (res, status, value, headers = {}) => {
        res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
        res.end(JSON.stringify(value));
    };
    const decodePath = value => { try { return decodeURIComponent(value); } catch { return ''; } };
    // The query's scope: '' (legacy) when absent, undefined when repeated or invalid.
    const queryScope = url => {
        const values = url.searchParams.getAll('scope');
        if (!values.length) return '';
        return values.length === 1 && validScope(values[0]) ? values[0] : undefined;
    };
    // Verifies the console's bearer token and rate limit; answers the request itself and returns undefined on failure.
    const authorize = async (req, res) => {
        const bearer = /^Bearer (\S+)$/i.exec(req.headers.authorization || '');
        if (!bearer) return void send(res, 401, { error: 'Bearer token required' }, { 'WWW-Authenticate': 'Bearer' });
        let payload;
        try {
            ({ payload } = await jwtVerify(bearer[1], keys, {
                issuer, algorithms: ['RS256'], requiredClaims: ['exp', 'iat', 'sub', 'azp'], currentDate: new Date(now()),
            }));
        } catch {
            return void send(res, 401, { error: 'Invalid or expired token' }, { 'WWW-Authenticate': 'Bearer' });
        }
        const platform = clients.get(payload.azp);
        if (!platform) return void send(res, 403, { error: 'Client is not allowed' });
        const minute = Math.floor(now() / 60000);
        const bucket = buckets.get(payload.azp);
        const count = bucket?.minute === minute ? bucket.count + 1 : 1;
        buckets.set(payload.azp, { minute, count });
        if (count > rateLimit) return void send(res, 429, { error: 'Rate limit exceeded' }, { 'Retry-After': String(60 - Math.floor(now() / 1000) % 60) });
        return platform;
    };
    // Reads a JSON body of at most `limit` bytes; answers the request itself and returns undefined on failure.
    const readJson = async (req, res, limit) => {
        if (!/^application\/json(?:\s*;.*)?$/i.test(req.headers['content-type'] || '')) return void send(res, 400, { error: 'Content-Type must be application/json' });
        try {
            const chunks = [];
            let size = 0;
            for await (const chunk of req) {
                size += chunk.length;
                if (size > limit) return void send(res, 400, { error: `Body exceeds ${limit} bytes` });
                chunks.push(chunk);
            }
            return JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch { return void send(res, 400, { error: 'Invalid JSON' }); }
    };
    const validTours = body => {
        if (!body || Array.isArray(body) || typeof body !== 'object' || Object.keys(body).length !== 1 ||
            !Array.isArray(body.tours) || body.tours.length > maxTours) return undefined;
        const seen = new Set();
        for (const tour of body.tours) {
            if (!tour || Array.isArray(tour) || typeof tour !== 'object' || Object.keys(tour).length !== 2 ||
                !Number.isSafeInteger(tour.id) || tour.id < 0 || seen.has(tour.id) ||
                !Number.isSafeInteger(tour.startsAt) || tour.startsAt < earliestAchievement || tour.startsAt > latestDeparture) return undefined;
            seen.add(tour.id);
        }
        return body.tours;
    };
    const trackRows = db.prepare('SELECT itemId AS id, startsAt, gleis FROM tracks WHERE scope = ? AND event = ? ORDER BY startsAt, itemId');
    const badgeRows = db.prepare('SELECT tourKey, badgeId FROM badges WHERE scope = ? AND event = ?');
    // With the hub on, each track gains its tour's badgeId and badgeImage (an admin's choice, else the name match of
    // the shop's tour title). A failing shop or hub only leaves them out.
    const trackMap = async (scope, event) => {
        const tracks = trackRows.all(scope, event);
        if (!hub.enabled || !tracks.length) return { event, tracks };
        const [lookup, list] = await Promise.all([titlesOf(scope), hub.badges()]);
        const overrides = new Map(badgeRows.all(scope, event).map(row => [row.tourKey, row.badgeId]));
        for (const track of tracks) {
            const title = lookup.titles.get(track.id);
            if (title === undefined) continue;
            const { id, badge } = resolveBadge(tourKey(title), overrides, list.badges);
            if (!id) continue;
            track.badgeId = id;
            if (badge?.image) track.badgeImage = badge.image;
        }
        return { event, tracks };
    };
    const moveTrack = db.prepare('UPDATE tracks SET startsAt = ? WHERE scope = ? AND event = ? AND itemId = ?');
    const insertTrack = db.prepare('INSERT INTO tracks (scope, event, itemId, startsAt, gleis, platform, assignedAt) VALUES (?, ?, ?, ?, ?, ?, ?)');
    // Assigned Gleise never change. Each unseen tour goes to Gleis 1 unless Gleis 1 is occupied: a tour there departs
    // less than a board's grace window (15 minutes) before or after it, so a board couldn't show both in time. Then it
    // goes to the first Gleis free in that window; when none is (three departures within 15 minutes), to the one with
    // the fewest such neighbours, ties to the lower number. Every scope has its own map, so equal tour lists on two
    // shops get equal Gleise.
    const assignTracks = (scope, event, tours, platform) => {
        db.exec('BEGIN IMMEDIATE');
        try {
            const known = new Map(trackRows.all(scope, event).map(row => [row.id, row]));
            const fresh = [];
            for (const tour of tours) {
                const row = known.get(tour.id);
                if (!row) fresh.push(tour);
                else if (row.startsAt !== tour.startsAt) {
                    moveTrack.run(tour.startsAt, scope, event, tour.id);
                    row.startsAt = tour.startsAt;
                }
            }
            fresh.sort((a, b) => a.startsAt - b.startsAt || a.id - b.id);
            const placed = [...known.values()];
            for (const tour of fresh) {
                const conflicts = gleis => placed.filter(row => row.gleis === gleis &&
                    Math.abs(row.startsAt - tour.startsAt) < departureWindow).length;
                let choice = gleise.find(gleis => conflicts(gleis) === 0);
                if (choice === undefined) {
                    console.warn(`More than ${gleise.length} tours of ${scope || 'legacy'} ${event} depart within 15 minutes of ${tour.startsAt}`);
                    choice = gleise.reduce((best, gleis) => conflicts(gleis) < conflicts(best) ? gleis : best);
                }
                insertTrack.run(scope, event, tour.id, tour.startsAt, choice, platform, Math.floor(now() / 1000));
                placed.push({ id: tour.id, startsAt: tour.startsAt, gleis: choice });
            }
            db.exec('COMMIT');
        } catch (error) {
            db.exec('ROLLBACK');
            throw error;
        }
    };
    const server = createServer(async (req, res) => {
        try {
            const url = new URL(req.url, 'http://localhost');
            if (req.method === 'GET' && url.pathname === '/healthz') {
                db.prepare('SELECT 1').get();
                return send(res, 200, { status: 'ok' });
            }
            if (req.method === 'GET' && url.pathname === '/openapi.json') return send(res, 200, openapi);
            if (url.pathname === '/admin' || url.pathname.startsWith('/admin/')) return await admin(req, res, url);
            if (req.method === 'GET' && url.pathname === '/api/courses') {
                const scope = queryScope(url);
                if (scope === undefined) return send(res, 400, { error: 'Invalid scope' });
                return send(res, 200, courses.all(scope));
            }
            if (req.method === 'GET' && url.pathname.startsWith('/api/scores/')) {
                let course;
                try { course = decodeURIComponent(url.pathname.slice('/api/scores/'.length)); }
                catch { return send(res, 400, { error: 'Invalid course' }); }
                const limits = url.searchParams.getAll('limit');
                const scope = queryScope(url);
                if (scope === undefined) return send(res, 400, { error: 'Invalid scope' });
                if (!coursePattern.test(course) || limits.length > 1 ||
                    (limits.length && (!/^[1-9][0-9]*$/.test(limits[0]) || !Number.isSafeInteger(Number(limits[0]))))) {
                    return send(res, 400, { error: 'Invalid course or limit' });
                }
                return send(res, 200, ranking.all(scope, course, limits.length ? Number(limits[0]) : -1));
            }
            const tracksEvent = url.pathname.startsWith('/api/tracks/') ? decodePath(url.pathname.slice('/api/tracks/'.length)) : undefined;
            const tracksScope = tracksEvent === undefined ? undefined : queryScope(url);
            if (tracksEvent !== undefined && req.method === 'GET') {
                if (!coursePattern.test(tracksEvent)) return send(res, 400, { error: 'Invalid event' });
                if (tracksScope === undefined) return send(res, 400, { error: 'Invalid scope' });
                return send(res, 200, await trackMap(tracksScope, tracksEvent));
            }
            const isTracks = tracksEvent !== undefined && req.method === 'PUT';
            if (!isTracks && (req.method !== 'POST' || url.pathname !== '/api/scores')) return send(res, 404, { error: 'Not found' });
            if (isTracks && !coursePattern.test(tracksEvent)) return send(res, 400, { error: 'Invalid event' });
            if (isTracks && tracksScope === undefined) return send(res, 400, { error: 'Invalid scope' });
            const platform = await authorize(req, res);
            if (!platform) return;
            const body = await readJson(req, res, isTracks ? 16384 : 4096);
            if (body === undefined) return;
            if (isTracks) {
                const tours = validTours(body);
                if (!tours) return send(res, 400, { error: 'Invalid tours' });
                assignTracks(tracksScope, tracksEvent, tours, platform);
                return send(res, 200, await trackMap(tracksScope, tracksEvent));
            }
            const fields = ['id', 'course', 'name', 'ms', 'achievedAt'];
            if (!body || Array.isArray(body) || typeof body !== 'object' ||
                !fields.every(field => Object.hasOwn(body, field)) ||
                Object.keys(body).length !== fields.length + (Object.hasOwn(body, 'scope') ? 1 : 0) ||
                (Object.hasOwn(body, 'scope') && !validScope(body.scope)) ||
                typeof body.id !== 'string' || !idPattern.test(body.id) ||
                typeof body.course !== 'string' || !coursePattern.test(body.course) ||
                typeof body.name !== 'string' || !/^[A-Z0-9._-]{1,3}$/.test(body.name) ||
                !Number.isInteger(body.ms) || body.ms < 1 || body.ms > 5999999 ||
                !Number.isInteger(body.achievedAt) || body.achievedAt < earliestAchievement || body.achievedAt > Math.floor(now() / 1000) + latestClockAhead) {
                return send(res, 400, { error: 'Invalid score fields' });
            }
            // Canonicalize both accepted UUID spellings to the same idempotency key (unique across scopes).
            const id = body.id.replaceAll('-', '').toLowerCase();
            const existing = byId.get(id);
            if (existing) return send(res, 200, existing);
            // submittedAt is the server's receive time; a retry returns the stored row above and never changes it.
            insert.run(id, body.scope ?? '', body.course, body.name, body.ms, platform, body.achievedAt, Math.floor(now() / 1000));
            return send(res, 201, byId.get(id));
        } catch (error) {
            console.error(error.message);
            if (!res.headersSent) send(res, 500, { error: 'Internal server error' });
            else res.destroy();
        }
    });
    server.requestTimeout = 10000;
    server.headersTimeout = 10000;
    server.once('close', () => db.close());
    return server;
}

// Brings a database of any earlier version to the current schema in place. Rows written before scopes existed belong to
// the legacy scope ''; scores stored before submittedAt existed keep it NULL.
function migrate(db) {
    db.exec('PRAGMA journal_mode = WAL');
    const columns = table => db.prepare(`PRAGMA table_info(${table})`).all().map(column => column.name);
    const tracksTable = name => `CREATE TABLE ${name} (
            scope TEXT NOT NULL DEFAULT '', event TEXT NOT NULL, itemId INTEGER NOT NULL, startsAt INTEGER NOT NULL,
            gleis INTEGER NOT NULL, platform TEXT NOT NULL, assignedAt INTEGER NOT NULL, PRIMARY KEY (scope, event, itemId)
        )`;
    db.exec('BEGIN IMMEDIATE');
    try {
        db.exec(`CREATE TABLE IF NOT EXISTS scores (
            id TEXT PRIMARY KEY, course TEXT NOT NULL, name TEXT NOT NULL,
            ms INTEGER NOT NULL, platform TEXT NOT NULL, achievedAt INTEGER NOT NULL, scope TEXT NOT NULL DEFAULT '',
            submittedAt INTEGER
        )`);
        if (!columns('scores').includes('scope')) db.exec("ALTER TABLE scores ADD COLUMN scope TEXT NOT NULL DEFAULT ''");
        // Server receive time in Unix seconds; NULL for scores stored before it was recorded.
        if (!columns('scores').includes('submittedAt')) db.exec('ALTER TABLE scores ADD COLUMN submittedAt INTEGER');
        db.exec(`DROP INDEX IF EXISTS scores_ranking;
            CREATE INDEX IF NOT EXISTS scores_scope_ranking ON scores(scope, course, ms, achievedAt, id)`);
        if (!columns('tracks').length) db.exec(tracksTable('tracks'));
        else if (!columns('tracks').includes('scope')) {
            // The primary key changes, which SQLite can only do by rebuilding the table.
            db.exec(`${tracksTable('tracks_scoped')};
                INSERT INTO tracks_scoped (scope, event, itemId, startsAt, gleis, platform, assignedAt)
                    SELECT '', event, itemId, startsAt, gleis, platform, assignedAt FROM tracks;
                DROP TABLE tracks;
                ALTER TABLE tracks_scoped RENAME TO tracks`);
        }
        // An admin's badge choice per tour (every date of a tour shares its key, see hub.js tourKey); '' means none.
        db.exec(`CREATE TABLE IF NOT EXISTS badges (
            scope TEXT NOT NULL DEFAULT '', event TEXT NOT NULL, tourKey TEXT NOT NULL, badgeId TEXT NOT NULL,
            changedAt INTEGER NOT NULL, PRIMARY KEY (scope, event, tourKey)
        )`);
        db.exec('COMMIT');
    } catch (error) {
        db.exec('ROLLBACK');
        throw error;
    }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const server = createApp();
    server.listen(Number(process.env.PORT || 3000), '0.0.0.0', () => console.log('Highscores service listening'));
    for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => server.close());
}
