import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { openapi } from './openapi.js';

const coursePattern = /^[a-z0-9_-]{1,31}$/;
const idPattern = /^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i;
const earliestAchievement = 1577836800; // 2020-01-01, well before either console port.
const latestDeparture = 4102444800; // 2100-01-01; tour start times are the consoles' local wall-clock seconds.
const maxTours = 300;
const gleise = [1, 2];

export function createApp({
    databasePath = process.env.DATABASE_PATH || '/data/scores.sqlite',
    issuer = process.env.OAUTH_URL || 'https://sso.by.vincent.mahn.ke/realms/sso.by.vincent.mahn.ke',
    console3ds = process.env.OAUTH_CONSOLE_3DS_CLIENT_ID,
    consoleXbox = process.env.OAUTH_CONSOLE_XBOX_CLIENT_ID,
    consoleSwitch = process.env.OAUTH_CONSOLE_SWITCH_CLIENT_ID,
    consoleGba = process.env.OAUTH_CONSOLE_GBA_CLIENT_ID,
    jwks,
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
    db.exec(`PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS scores (
            id TEXT PRIMARY KEY, course TEXT NOT NULL, name TEXT NOT NULL,
            ms INTEGER NOT NULL, platform TEXT NOT NULL, achievedAt INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS scores_ranking ON scores(course, ms, achievedAt, id);
        CREATE TABLE IF NOT EXISTS tracks (
            event TEXT NOT NULL, itemId INTEGER NOT NULL, startsAt INTEGER NOT NULL, gleis INTEGER NOT NULL,
            platform TEXT NOT NULL, assignedAt INTEGER NOT NULL, PRIMARY KEY (event, itemId)
        );`);
    const insert = db.prepare('INSERT INTO scores (id, course, name, ms, platform, achievedAt) VALUES (?, ?, ?, ?, ?, ?)');
    const byId = db.prepare('SELECT * FROM scores WHERE id = ?');
    const ranking = db.prepare('SELECT name, ms, platform, achievedAt FROM scores WHERE course = ? ORDER BY ms, achievedAt, id LIMIT ?');
    const buckets = new Map();
    const send = (res, status, value, headers = {}) => {
        res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
        res.end(JSON.stringify(value));
    };
    const decodePath = value => { try { return decodeURIComponent(value); } catch { return ''; } };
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
    const trackRows = db.prepare('SELECT itemId AS id, startsAt, gleis FROM tracks WHERE event = ? ORDER BY startsAt, itemId');
    const trackMap = event => ({ event, tracks: trackRows.all(event) });
    const moveTrack = db.prepare('UPDATE tracks SET startsAt = ? WHERE event = ? AND itemId = ?');
    const insertTrack = db.prepare('INSERT INTO tracks (event, itemId, startsAt, gleis, platform, assignedAt) VALUES (?, ?, ?, ?, ?, ?)');
    // Assigned Gleise never change. Each unseen tour goes to the Gleis that has no departure at its start time and
    // has been idle the longest before it, so tours starting together always split and the load alternates.
    const assignTracks = (event, tours, platform) => {
        db.exec('BEGIN IMMEDIATE');
        try {
            const known = new Map(trackRows.all(event).map(row => [row.id, row]));
            const fresh = [];
            for (const tour of tours) {
                const row = known.get(tour.id);
                if (!row) fresh.push(tour);
                else if (row.startsAt !== tour.startsAt) {
                    moveTrack.run(tour.startsAt, event, tour.id);
                    row.startsAt = tour.startsAt;
                }
            }
            fresh.sort((a, b) => a.startsAt - b.startsAt || a.id - b.id);
            const placed = [...known.values()];
            for (const tour of fresh) {
                const candidates = gleise.map(gleis => {
                    const before = placed.filter(row => row.gleis === gleis && row.startsAt <= tour.startsAt);
                    return {
                        gleis,
                        busy: before.some(row => row.startsAt === tour.startsAt),
                        last: before.reduce((latest, row) => Math.max(latest, row.startsAt), -Infinity),
                    };
                });
                const open = candidates.filter(candidate => !candidate.busy);
                if (!open.length) console.warn(`More than ${gleise.length} tours of ${event} start at ${tour.startsAt}`);
                const choice = (open.length ? open : candidates).reduce((best, candidate) => candidate.last < best.last ? candidate : best);
                insertTrack.run(event, tour.id, tour.startsAt, choice.gleis, platform, Math.floor(now() / 1000));
                placed.push({ id: tour.id, startsAt: tour.startsAt, gleis: choice.gleis });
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
            if (req.method === 'GET' && url.pathname === '/api/courses') {
                return send(res, 200, db.prepare('SELECT course, COUNT(*) AS count, MIN(ms) AS bestMs FROM scores GROUP BY course ORDER BY course').all());
            }
            if (req.method === 'GET' && url.pathname.startsWith('/api/scores/')) {
                let course;
                try { course = decodeURIComponent(url.pathname.slice('/api/scores/'.length)); }
                catch { return send(res, 400, { error: 'Invalid course' }); }
                const limits = url.searchParams.getAll('limit');
                if (!coursePattern.test(course) || limits.length > 1 ||
                    (limits.length && (!/^[1-9][0-9]*$/.test(limits[0]) || !Number.isSafeInteger(Number(limits[0]))))) {
                    return send(res, 400, { error: 'Invalid course or limit' });
                }
                return send(res, 200, ranking.all(course, limits.length ? Number(limits[0]) : -1));
            }
            const tracksEvent = url.pathname.startsWith('/api/tracks/') ? decodePath(url.pathname.slice('/api/tracks/'.length)) : undefined;
            if (tracksEvent !== undefined && req.method === 'GET') {
                if (!coursePattern.test(tracksEvent)) return send(res, 400, { error: 'Invalid event' });
                return send(res, 200, trackMap(tracksEvent));
            }
            const isTracks = tracksEvent !== undefined && req.method === 'PUT';
            if (!isTracks && (req.method !== 'POST' || url.pathname !== '/api/scores')) return send(res, 404, { error: 'Not found' });
            if (isTracks && !coursePattern.test(tracksEvent)) return send(res, 400, { error: 'Invalid event' });
            const platform = await authorize(req, res);
            if (!platform) return;
            const body = await readJson(req, res, isTracks ? 16384 : 4096);
            if (body === undefined) return;
            if (isTracks) {
                const tours = validTours(body);
                if (!tours) return send(res, 400, { error: 'Invalid tours' });
                assignTracks(tracksEvent, tours, platform);
                return send(res, 200, trackMap(tracksEvent));
            }
            const fields = ['id', 'course', 'name', 'ms', 'achievedAt'];
            if (!body || Array.isArray(body) || typeof body !== 'object' ||
                Object.keys(body).length !== fields.length || !fields.every(field => Object.hasOwn(body, field)) ||
                typeof body.id !== 'string' || !idPattern.test(body.id) ||
                typeof body.course !== 'string' || !coursePattern.test(body.course) ||
                typeof body.name !== 'string' || !/^[A-Z0-9._-]{1,3}$/.test(body.name) ||
                !Number.isInteger(body.ms) || body.ms < 1 || body.ms > 5999999 ||
                !Number.isInteger(body.achievedAt) || body.achievedAt < earliestAchievement || body.achievedAt > Math.floor(now() / 1000) + 300) {
                return send(res, 400, { error: 'Invalid score fields' });
            }
            // Canonicalize both accepted UUID spellings to the same idempotency key.
            const id = body.id.replaceAll('-', '').toLowerCase();
            const existing = byId.get(id);
            if (existing) return send(res, 200, existing);
            insert.run(id, body.course, body.name, body.ms, platform, body.achievedAt);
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

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const server = createApp();
    server.listen(Number(process.env.PORT || 3000), '0.0.0.0', () => console.log('Highscores service listening'));
    for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => server.close());
}
