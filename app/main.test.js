import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, rmSync } from 'node:fs';
import { generateKeyPair, exportJWK, createLocalJWKSet, SignJWT } from 'jose';
import { DatabaseSync } from 'node:sqlite';
import { createApp } from './main.js';
import { publicAddress, widgetUrl } from './admin.js';
import { createHub, tourKey, tourTitle } from './hub.js';

const issuer = 'https://keycloak.example/realms/test';
const nowSeconds = 1792956000;
const { privateKey, publicKey } = await generateKeyPair('RS256');
const jwk = { ...await exportJWK(publicKey), kid: 'local', alg: 'RS256', use: 'sig' };
const jwks = createLocalJWKSet({ keys: [jwk] });
const token = async (azp = 'console-3ds', changes = {}) => new SignJWT({ azp, ...changes })
    .setProtectedHeader({ alg: 'RS256', kid: 'local' }).setIssuer(issuer)
    .setSubject('service-account-console').setIssuedAt(nowSeconds).setExpirationTime(nowSeconds + 3600)
    .sign(privateKey);
const valid = { id: '12345678-1234-1234-1234-123456789abc', course: 'ccchh', name: 'VIM', ms: 12345, achievedAt: nowSeconds };
async function fixture(t, options = {}) {
    const server = createApp({ databasePath: ':memory:', issuer, console3ds: 'console-3ds', consoleXbox: 'console-xbox', consoleSwitch: 'console-switch', consoleGba: 'console-gba', jwks, now: () => nowSeconds * 1000, ...options });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => server.listening ? new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }) : undefined);
    const base = `http://127.0.0.1:${server.address().port}`;
    const defaultToken = await token();
    const post = async (body = valid, accessToken = defaultToken, headers = {}) => fetch(`${base}/api/scores`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${accessToken}`, ...headers }, body: JSON.stringify(body),
    });
    return { server, base, post };
}

test('public endpoints, ranking, platform attribution and idempotency', async t => {
    const { base, post } = await fixture(t);
    assert.deepEqual(await (await fetch(`${base}/healthz`)).json(), { status: 'ok' });
    assert.equal((await (await fetch(`${base}/openapi.json`)).json()).openapi, '3.0.3');
    assert.deepEqual(await (await fetch(`${base}/api/scores/unknown`)).json(), []);
    const created = await post();
    assert.equal(created.status, 201);
    const row = await created.json();
    assert.equal(row.platform, '3ds');
    assert.equal(row.id, valid.id.replaceAll('-', ''));
    const duplicate = await post({ ...valid, name: 'NEW', id: row.id.toUpperCase() });
    assert.equal(duplicate.status, 200);
    assert.deepEqual(await duplicate.json(), row);
    assert.equal((await post({ ...valid, id: 'b'.repeat(32), achievedAt: nowSeconds - 1 }, await token('console-xbox'))).status, 201);
    assert.equal((await post({ ...valid, id: 'c'.repeat(32), ms: 1000 })).status, 201);
    const fromSwitch = await post({ ...valid, id: 'f'.repeat(32), ms: 20000 }, await token('console-switch'));
    assert.equal(fromSwitch.status, 201);
    assert.equal((await fromSwitch.json()).platform, 'switch');
    const fromGba = await post({ ...valid, id: 'a1'.repeat(16), ms: 30000 }, await token('console-gba'));
    assert.equal(fromGba.status, 201);
    assert.equal((await fromGba.json()).platform, 'gba');
    assert.equal((await post({ ...valid, id: 'd'.repeat(32), course: 'another' })).status, 201);
    const scores = await (await fetch(`${base}/api/scores/ccchh`)).json();
    assert.deepEqual(scores.map(s => [s.ms, s.platform]), [[1000, '3ds'], [12345, 'xbox'], [12345, '3ds'], [20000, 'switch'], [30000, 'gba']]);
    assert.deepEqual(Object.keys(scores[0]).sort(), ['achievedAt', 'ms', 'name', 'platform', 'submittedAt']);
    assert.equal(scores[0].submittedAt, nowSeconds);
    assert.equal((await (await fetch(`${base}/api/scores/ccchh?limit=1`)).json()).length, 1);
    assert.deepEqual(await (await fetch(`${base}/api/courses`)).json(), [{ course: 'another', count: 1, bestMs: 12345 }, { course: 'ccchh', count: 5, bestMs: 1000 }]);
});

test('accept a 3DS score whose local clock runs ahead of the server', async t => {
    const { base, post } = await fixture(t);
    // The 3DS's clock has no time zone: in Germany its time is an hour (in summer two) ahead of the server's UTC.
    const ahead = { ...valid, id: 'c'.repeat(32), achievedAt: nowSeconds + 3600 };
    assert.equal((await post(ahead)).status, 201);
    const [row] = await (await fetch(`${base}/api/scores/${valid.course}`)).json();
    assert.equal(row.achievedAt, nowSeconds + 3600);
    assert.equal(row.submittedAt, nowSeconds);
});

test('reject malformed submissions and invalid limits without inserting rows', async t => {
    const { base, post } = await fixture(t);
    const cases = [null, [], 1, {}, { ...valid, extra: true }, { ...valid, platform: '3ds' },
        ...['', 'abcd', 12].map(id => ({ ...valid, id })),
        ...['UPPER', '../oops', 'a'.repeat(32), null].map(course => ({ ...valid, course })),
        ...['', 'abcd', 'abc', 'A B', '😀', 1].map(name => ({ ...valid, name })),
        ...[0, 6000000, 1.5, '12345', null].map(ms => ({ ...valid, ms })),
        ...[0, 1577836799, nowSeconds + 14 * 3600 + 301, 1.5, '1792956000'].map(achievedAt => ({ ...valid, achievedAt }))];
    for (const body of cases) assert.equal((await post(body)).status, 400, JSON.stringify(body));
    assert.equal((await post(valid, await token(), { 'Content-Type': 'text/plain' })).status, 400);
    for (const path of ['CCCHH', '%ZZ', 'ccchh?limit=0', 'ccchh?limit=-1', 'ccchh?limit=1.2', 'ccchh?limit=', 'ccchh?limit=9007199254740992', 'ccchh?limit=1&limit=2']) {
        assert.equal((await fetch(`${base}/api/scores/${path}`)).status, 400, path);
    }
    assert.deepEqual(await (await fetch(`${base}/api/courses`)).json(), []);
    const auth = await token();
    for (const body of ['{', ' '.repeat(4097)]) {
        assert.equal((await fetch(`${base}/api/scores`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${auth}` }, body })).status, 400);
    }
});

test('requires valid signed, unexpired issuer-matched tokens and allowed azp', async t => {
    const { post } = await fixture(t);
    assert.equal((await post(valid, '')).status, 401);
    assert.equal((await post(valid, 'garbage')).status, 401);
    assert.equal((await post(valid, await token('unknown'))).status, 403);
    const sign = (payload, key = privateKey) => new SignJWT(payload).setProtectedHeader({ alg: 'RS256', kid: 'local' }).sign(key);
    const payload = { iss: issuer, sub: 'service-account', iat: nowSeconds, exp: nowSeconds + 60, azp: 'console-3ds' };
    for (const changes of [{ iss: 'https://wrong.example' }, { exp: nowSeconds - 1 }, { exp: undefined }, { azp: undefined }, { sub: undefined }, { iat: undefined }, { nbf: nowSeconds + 300 }]) {
        assert.equal((await post(valid, await sign({ ...payload, ...changes }))).status, 401);
    }
    const wrongKey = await generateKeyPair('RS256');
    assert.equal((await post(valid, await sign(payload, wrongKey.privateKey))).status, 401);
    assert.equal((await post()).status, 201);
});

test('rate limit is per authorized client and resets next minute', async t => {
    let clock = nowSeconds * 1000;
    const { post } = await fixture(t, { rateLimit: 1, now: () => clock });
    assert.equal((await post()).status, 201);
    const limited = await post();
    assert.equal(limited.status, 429);
    assert.ok(Number(limited.headers.get('Retry-After')) > 0);
    assert.equal((await post({ ...valid, id: 'e'.repeat(32) }, await token('console-xbox'))).status, 201);
    clock += 60000;
    assert.equal((await post()).status, 200);
});

test('SQLite survives closing and reopening the service', async t => {
    const directory = `.test-data-${process.pid}`;
    mkdirSync(directory);
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const databasePath = `${directory}/scores.sqlite`;
    const first = await fixture(t, { databasePath });
    assert.equal((await first.post()).status, 201);
    await new Promise(resolve => { first.server.closeAllConnections(); first.server.close(resolve); });
    const second = await fixture(t, { databasePath });
    assert.equal((await second.post()).status, 200);
});

test('fails closed when console client configuration is missing or ambiguous', () => {
    for (const ids of [{ console3ds: '', consoleXbox: 'x' }, { console3ds: 'same', consoleXbox: 'same' }]) {
        assert.throws(() => createApp({ databasePath: ':memory:', ...ids }), /Two distinct/);
    }
    for (const consoleSwitch of ['a', 'b']) {
        assert.throws(() => createApp({ databasePath: ':memory:', console3ds: 'a', consoleXbox: 'b', consoleSwitch }), /must differ/);
    }
    for (const consoleGba of ['a', 'b', 'c']) {
        assert.throws(() => createApp({ databasePath: ':memory:', console3ds: 'a', consoleXbox: 'b', consoleSwitch: 'c', consoleGba }), /must differ/);
    }
});

test('without a Switch client id a Switch token is refused', async t => {
    const { post } = await fixture(t, { consoleSwitch: '' });
    assert.equal((await post(valid, await token('console-switch'))).status, 403);
});

test('without a GBA client id a GBA token is refused', async t => {
    const { post } = await fixture(t, { consoleGba: '' });
    assert.equal((await post(valid, await token('console-gba'))).status, 403);
});

test('tracks: simultaneous departures split, Gleise alternate and never change', async t => {
    const { base } = await fixture(t);
    const put = async (tours, azp = 'console-3ds', event = '40c3ht') => fetch(`${base}/api/tracks/${event}`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${await token(azp)}` }, body: JSON.stringify({ tours }),
    });
    const at = (hour, minute = 0) => nowSeconds + hour * 3600 + minute * 60;
    assert.deepEqual(await (await fetch(`${base}/api/tracks/40c3ht`)).json(), { event: '40c3ht', tracks: [] });
    // 14:15 DESY, 14:30 Senderkombinat + Wunderland, 14:45 DESY EN + XFEL EN, 15:00 Flora.
    const day = [{ id: 10, startsAt: at(14, 15) }, { id: 21, startsAt: at(14, 30) }, { id: 20, startsAt: at(14, 30) },
        { id: 31, startsAt: at(14, 45) }, { id: 30, startsAt: at(14, 45) }, { id: 40, startsAt: at(15) }];
    const first = await put(day);
    assert.equal(first.status, 200);
    const gleisOf = map => Object.fromEntries(map.tracks.map(row => [row.id, row.gleis]));
    const map = await first.json();
    assert.deepEqual(map.tracks.map(row => row.id), [10, 20, 21, 30, 31, 40]);
    // Gleis 1 unless a tour there departs within 15 minutes: only the second of two simultaneous tours takes Gleis 2.
    assert.deepEqual(gleisOf(map), { 10: 1, 20: 1, 21: 2, 30: 1, 31: 2, 40: 1 });
    // The Switch reports the same list plus a new evening slot and a moved Flora: nothing announced changes.
    const second = await (await put([...day.slice(0, 5), { id: 40, startsAt: at(15, 30) }, { id: 50, startsAt: at(17) }], 'console-switch')).json();
    assert.deepEqual(gleisOf(second), { ...gleisOf(map), 50: 1 });
    assert.equal(second.tracks.find(row => row.id === 40).startsAt, at(15, 30));
    // 14:20 has neighbours within 15 minutes on both Gleise (14:15 and 14:30 on 1, 14:30 on 2): the fewer wins.
    assert.equal(gleisOf(await (await put([{ id: 60, startsAt: at(14, 20) }])).json())[60], 2);
    // A tour 10 minutes after a Gleis-1 departure goes to Gleis 2; 15 minutes after, Gleis 1 is free again.
    const near = gleisOf(await (await put([{ id: 70, startsAt: at(18) }, { id: 71, startsAt: at(18, 10) }, { id: 72, startsAt: at(18, 25) }])).json());
    assert.deepEqual([near[70], near[71], near[72]], [1, 2, 1]);
    assert.deepEqual(await (await fetch(`${base}/api/tracks/40c3ht`)).json(), await (await put([])).json());
    assert.deepEqual((await (await fetch(`${base}/api/tracks/other`)).json()).tracks, []);
});

test('tracks: reject malformed reports and unauthenticated writes', async t => {
    const { base } = await fixture(t);
    const auth = await token();
    const put = (body, event = '40c3ht', headers = {}) => fetch(`${base}/api/tracks/${event}`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${auth}`, ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body),
    });
    const tour = { id: 1, startsAt: nowSeconds };
    const cases = [null, [], {}, { tours: {} }, { tours: [tour], extra: 1 }, { tours: [tour, tour] }, { tours: Array.from({ length: 301 }, (_, id) => ({ id, startsAt: nowSeconds })) },
        ...[{ ...tour, gleis: 1 }, { id: -1, startsAt: nowSeconds }, { id: 1.5, startsAt: nowSeconds }, { id: '1', startsAt: nowSeconds },
            { id: 1, startsAt: 1577836799 }, { id: 1, startsAt: 4102444801 }, { id: 1 }, null].map(row => ({ tours: [row] }))];
    for (const body of cases) assert.equal((await put(body)).status, 400, JSON.stringify(body));
    assert.equal((await put('{')).status, 400);
    assert.equal((await put({ tours: [tour] }, '40C3')).status, 400);
    assert.equal((await fetch(`${base}/api/tracks/%ZZ`)).status, 400);
    assert.equal((await put({ tours: [tour] }, '40c3ht', { 'Content-Type': 'text/plain' })).status, 400);
    assert.equal((await put({ tours: [tour] }, '40c3ht', { Authorization: '' })).status, 401);
    assert.equal((await put({ tours: [tour] }, '40c3ht', { Authorization: `Bearer ${await token('unknown')}` })).status, 403);
    assert.equal((await fetch(`${base}/api/tracks/40c3ht`, { method: 'POST' })).status, 404);
    assert.deepEqual((await (await fetch(`${base}/api/tracks/40c3ht`)).json()).tracks, []);
});

test('tracks survive closing and reopening the service', async t => {
    const directory = `.test-data-tracks-${process.pid}`;
    mkdirSync(directory);
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const databasePath = `${directory}/scores.sqlite`;
    const first = await fixture(t, { databasePath });
    const body = JSON.stringify({ tours: [{ id: 7, startsAt: nowSeconds }, { id: 8, startsAt: nowSeconds }] });
    const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${await token()}` };
    const before = await (await fetch(`${first.base}/api/tracks/40c3ht`, { method: 'PUT', headers, body })).json();
    await new Promise(resolve => { first.server.closeAllConnections(); first.server.close(resolve); });
    const second = await fixture(t, { databasePath });
    assert.deepEqual(await (await fetch(`${second.base}/api/tracks/40c3ht`)).json(), before);
});

const shop = 'tickets.hamburg.ccc.de/hackertours/40c3ht';
const localShop = '127.0.0.1:8345/hackertours/40c3ht';
const validScopeExamples = [shop, localShop, 'pretix.by.vincent.mahn.ke/hackertours/39c3ht', `shop.example:8443/pretix/~sub/org/${'e'.repeat(160)}`];

test('scopes: scores and courses are separate per shop, requests without a scope stay legacy', async t => {
    const { base, post } = await fixture(t);
    assert.equal((await post()).status, 201);
    const scoped = await post({ ...valid, id: 'a'.repeat(32), ms: 999, scope: shop });
    assert.equal(scoped.status, 201);
    assert.equal((await scoped.json()).scope, shop);
    assert.equal((await post({ ...valid, id: 'b'.repeat(32), ms: 888, scope: localShop })).status, 201);
    const board = async query => (await (await fetch(`${base}/api/scores/ccchh${query}`)).json()).map(row => row.ms);
    assert.deepEqual(await board(''), [12345]);
    assert.deepEqual(await board(`?scope=${encodeURIComponent(shop)}`), [999]);
    assert.deepEqual(await board(`?scope=${localShop}&limit=5`), [888]);
    assert.deepEqual(await board('?scope=pretix.example/other/event'), []);
    const courses = async query => (await (await fetch(`${base}/api/courses${query}`)).json());
    assert.deepEqual(await courses(''), [{ course: 'ccchh', count: 1, bestMs: 12345 }]);
    assert.deepEqual(await courses(`?scope=${shop}`), [{ course: 'ccchh', count: 1, bestMs: 999 }]);
    // An id stays one score: resubmitting it under another scope returns the stored row.
    const again = await post({ ...valid, scope: shop });
    assert.equal(again.status, 200);
    assert.equal((await again.json()).scope, '');
    for (const scope of ['', 'Tickets.example/a/b', 'host/event', 'host/a/b/', 'https://host/a/b', 'host:123456/a/b', `${'a'.repeat(191)}/org/event`, null, 1]) {
        assert.equal((await post({ ...valid, id: 'c'.repeat(32), scope })).status, 400, JSON.stringify(scope));
    }
    for (const query of ['?scope=', '?scope=HOST/a/b', `?scope=${shop}&scope=${shop}`, '?scope=host%2Fa']) {
        assert.equal((await fetch(`${base}/api/scores/ccchh${query}`)).status, 400, query);
        assert.equal((await fetch(`${base}/api/courses${query}`)).status, 400, query);
        assert.equal((await fetch(`${base}/api/tracks/40c3ht${query}`)).status, 400, query);
    }
    assert.deepEqual(await board(''), [12345]);
});

test('scopes: every documented scope shape is accepted', async t => {
    const { base, post } = await fixture(t);
    for (const [index, scope] of validScopeExamples.entries()) {
        assert.equal((await post({ ...valid, id: String(index).repeat(32), scope })).status, 201, scope);
        assert.equal((await (await fetch(`${base}/api/scores/ccchh?scope=${encodeURIComponent(scope)}`)).json()).length, 1, scope);
    }
});

test('scopes: Gleis maps are separate per shop and follow the same rule', async t => {
    const { base } = await fixture(t);
    const auth = await token();
    const put = (tours, query = '') => fetch(`${base}/api/tracks/40c3ht${query}`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${auth}` }, body: JSON.stringify({ tours }),
    });
    const tours = [{ id: 1, startsAt: nowSeconds }, { id: 2, startsAt: nowSeconds }, { id: 3, startsAt: nowSeconds + 900 }];
    const legacy = await (await put(tours)).json();
    // The local shop reuses item 1 for a later tour: it must not see or move the live shop's Gleise.
    const local = await (await put([{ id: 1, startsAt: nowSeconds + 1800 }], `?scope=${localShop}`)).json();
    assert.deepEqual(local, { event: '40c3ht', tracks: [{ id: 1, startsAt: nowSeconds + 1800, gleis: 1 }] });
    const live = await (await put(tours, `?scope=${encodeURIComponent(shop)}`)).json();
    assert.deepEqual(live, legacy, 'equal tour lists get equal Gleise on every shop');
    assert.deepEqual(await (await fetch(`${base}/api/tracks/40c3ht`)).json(), legacy);
    assert.deepEqual(await (await fetch(`${base}/api/tracks/40c3ht?scope=${localShop}`)).json(), local);
    assert.deepEqual((await (await fetch(`${base}/api/tracks/40c3ht?scope=pretix.example/x/y`)).json()).tracks, []);
    assert.equal((await put(tours, '?scope=bad')).status, 400);
});

test('migrates a database of the unscoped version in place', async t => {
    const directory = `.test-data-migration-${process.pid}`;
    mkdirSync(directory);
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const databasePath = `${directory}/scores.sqlite`;
    const old = new DatabaseSync(databasePath);
    old.exec(`PRAGMA journal_mode = WAL;
        CREATE TABLE scores (
            id TEXT PRIMARY KEY, course TEXT NOT NULL, name TEXT NOT NULL,
            ms INTEGER NOT NULL, platform TEXT NOT NULL, achievedAt INTEGER NOT NULL
        );
        CREATE INDEX scores_ranking ON scores(course, ms, achievedAt, id);
        CREATE TABLE tracks (
            event TEXT NOT NULL, itemId INTEGER NOT NULL, startsAt INTEGER NOT NULL, gleis INTEGER NOT NULL,
            platform TEXT NOT NULL, assignedAt INTEGER NOT NULL, PRIMARY KEY (event, itemId)
        );`);
    old.prepare('INSERT INTO scores VALUES (?, ?, ?, ?, ?, ?)').run('9'.repeat(32), 'ccchh', 'OLD', 4242, 'xbox', nowSeconds - 86400);
    old.prepare('INSERT INTO tracks VALUES (?, ?, ?, ?, ?, ?)').run('40c3ht', 5, nowSeconds, 2, '3ds', nowSeconds - 60);
    old.close();
    const { base, post } = await fixture(t, { databasePath });
    assert.deepEqual(await (await fetch(`${base}/api/scores/ccchh`)).json(), [{ name: 'OLD', ms: 4242, platform: 'xbox', achievedAt: nowSeconds - 86400, submittedAt: null }]);
    assert.deepEqual(await (await fetch(`${base}/api/scores/ccchh?scope=${shop}`)).json(), []);
    assert.deepEqual(await (await fetch(`${base}/api/tracks/40c3ht`)).json(), { event: '40c3ht', tracks: [{ id: 5, startsAt: nowSeconds, gleis: 2 }] });
    const resubmitted = await post({ id: '9'.repeat(32), course: 'ccchh', name: 'OLD', ms: 4242, achievedAt: nowSeconds - 86400 });
    assert.equal(resubmitted.status, 200);
    assert.deepEqual(await resubmitted.json(), { id: '9'.repeat(32), scope: '', course: 'ccchh', name: 'OLD', ms: 4242, platform: 'xbox', achievedAt: nowSeconds - 86400, submittedAt: null });
    const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${await token()}` };
    const scoped = await fetch(`${base}/api/tracks/40c3ht?scope=${shop}`, { method: 'PUT', headers, body: JSON.stringify({ tours: [{ id: 5, startsAt: nowSeconds }] }) });
    assert.deepEqual((await scoped.json()).tracks, [{ id: 5, startsAt: nowSeconds, gleis: 1 }]);
    const check = new DatabaseSync(databasePath, { readOnly: true });
    t.after(() => check.close());
    assert.deepEqual(check.prepare("SELECT name FROM pragma_index_info('sqlite_autoindex_tracks_1')").all().map(row => row.name), ['scope', 'event', 'itemId']);
    assert.deepEqual(check.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'scores_%'").all().map(row => row.name), ['scores_scope_ranking']);
});

test('submittedAt is the server receive time and survives idempotent retries', async t => {
    let clock = nowSeconds * 1000;
    const { base, post } = await fixture(t, { now: () => clock });
    const achievedAt = nowSeconds - 3600; // the console's clock: an hour earlier, e.g. a delayed upload
    const created = await post({ ...valid, achievedAt });
    assert.equal(created.status, 201);
    const row = await created.json();
    assert.equal(row.submittedAt, nowSeconds);
    assert.equal(row.achievedAt, achievedAt);
    clock += 125000;
    const retry = await post({ ...valid, achievedAt });
    assert.equal(retry.status, 200);
    assert.deepEqual(await retry.json(), row);
    assert.equal((await post({ ...valid, id: 'e'.repeat(32), ms: 1, scope: shop })).status, 201);
    assert.deepEqual((await (await fetch(`${base}/api/scores/ccchh`)).json()).map(score => score.submittedAt), [nowSeconds]);
    assert.deepEqual((await (await fetch(`${base}/api/scores/ccchh?scope=${shop}`)).json()).map(score => score.submittedAt), [nowSeconds + 125]);
    assert.equal((await post({ ...valid, id: 'f'.repeat(32), submittedAt: nowSeconds })).status, 400, 'clients cannot set it');
});

// A local stand-in for Keycloak: discovery, JWKS and a token endpoint that checks the client secret and PKCE.
// The "browser login" at the authorization endpoint is skipped: authorize() hands out a code for a user directly.
async function fakeSso(t) {
    const keys = await generateKeyPair('RS256');
    const publicJwk = { ...await exportJWK(keys.publicKey), kid: 'sso', alg: 'RS256', use: 'sig' };
    const codes = new Map();
    const requests = [];
    const server = createServer(async (req, res) => {
        const url = new URL(req.url, sso.issuer);
        url.pathname = url.pathname.replace(/^\/realms\/test/, '');
        const json = (status, value) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(value)); };
        if (url.pathname === '/.well-known/openid-configuration') {
            return json(200, { issuer: sso.issuer, authorization_endpoint: `${sso.issuer}/auth`, token_endpoint: `${sso.issuer}/token`, jwks_uri: `${sso.issuer}/certs` });
        }
        if (url.pathname === '/certs') return json(200, { keys: [publicJwk] });
        if (url.pathname !== '/token' || req.method !== 'POST') return json(404, {});
        let body = '';
        for await (const chunk of req) body += chunk;
        const form = new URLSearchParams(body);
        requests.push(Object.fromEntries(form));
        const grant = codes.get(form.get('code'));
        codes.delete(form.get('code'));
        if (form.get('client_id') !== 'highscores-admin' || form.get('client_secret') !== 'admin-secret' || !grant ||
            form.get('grant_type') !== 'authorization_code' || form.get('redirect_uri') !== grant.redirectUri ||
            createHash('sha256').update(form.get('code_verifier') || '').digest('base64url') !== grant.challenge) {
            return json(400, { error: 'invalid_grant' });
        }
        const sign = claims => new SignJWT({ sub: grant.user.sub, ...claims }).setProtectedHeader({ alg: 'RS256', kid: 'sso' })
            .setIssuer(grant.issuer ?? sso.issuer).setIssuedAt(nowSeconds).setExpirationTime(nowSeconds + 300).sign(keys.privateKey);
        json(200, {
            token_type: 'Bearer',
            id_token: await sign({ aud: 'highscores-admin', azp: 'highscores-admin', nonce: grant.nonce, preferred_username: grant.user.name }),
            access_token: await sign({ aud: 'account', azp: grant.azp ?? 'highscores-admin', resource_access: grant.user.access }),
        });
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
    const sso = {
        issuer: `http://127.0.0.1:${server.address().port}/realms/test`, codes, requests,
        authorize(location, user, overrides = {}) {
            const target = new URL(location);
            const code = randomUUID();
            codes.set(code, {
                user, nonce: target.searchParams.get('nonce'), challenge: target.searchParams.get('code_challenge'),
                redirectUri: target.searchParams.get('redirect_uri'), ...overrides,
            });
            return { code, state: target.searchParams.get('state') };
        },
    };
    return sso;
}
const adminUser = { sub: 'user-admin', name: 'vincent', access: { 'realm-management': { roles: ['view-users', 'manage-users'] }, account: { roles: ['manage-account'] } } };
const plainUser = { sub: 'user-plain', name: 'guest', access: { account: { roles: ['manage-account', 'manage-users'] }, 'realm-management': { roles: ['view-users'] } } };
const cookieOf = response => response.headers.getSetCookie().map(line => line.split(';')[0]).filter(pair => !pair.endsWith('=')).join('; ');

async function adminFixture(t, options = {}) {
    const sso = await fakeSso(t);
    const app = await fixture(t, {
        oidcIssuer: sso.issuer, oidcClientId: 'highscores-admin', oidcClientSecret: 'admin-secret',
        sessionSecret: 'test-session-secret-of-at-least-32-characters', appBaseUrl: 'http://placeholder.invalid', ...options,
    });
    return { ...app, sso };
}
// The app's base URL is only known after listen, so the fixture starts a second app on the same database when needed.
async function adminApp(t, options = {}) {
    const directory = `.test-data-admin-${process.pid}-${randomUUID()}`;
    mkdirSync(directory);
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const databasePath = `${directory}/scores.sqlite`;
    const sso = await fakeSso(t);
    const port = await new Promise(resolve => {
        const probe = createServer().listen(0, '127.0.0.1', () => { const { port } = probe.address(); probe.close(() => resolve(port)); });
    });
    const server = createApp({
        databasePath, issuer, console3ds: 'console-3ds', consoleXbox: 'console-xbox', consoleSwitch: 'console-switch', consoleGba: 'console-gba',
        jwks, now: () => nowSeconds * 1000, oidcIssuer: sso.issuer, oidcClientId: 'highscores-admin', oidcClientSecret: 'admin-secret',
        sessionSecret: 'test-session-secret-of-at-least-32-characters', appBaseUrl: `http://127.0.0.1:${port}`, ...options,
    });
    server.listen(port, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
    const base = `http://127.0.0.1:${port}`;
    const auth = await token();
    const post = async body => fetch(`${base}/api/scores`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${auth}` }, body: JSON.stringify(body),
    });
    const login = async (user, overrides) => {
        const start = await fetch(`${base}/admin/login`, { redirect: 'manual' });
        assert.equal(start.status, 302);
        const location = start.headers.get('location');
        const { code, state } = sso.authorize(location, user, overrides);
        return fetch(`${base}/admin/callback?${new URLSearchParams({ code, state })}`, { redirect: 'manual', headers: { Cookie: cookieOf(start) } });
    };
    const session = async user => {
        const response = await login(user);
        assert.equal(response.status, 303);
        assert.equal(response.headers.get('location'), '/admin');
        return cookieOf(response);
    };
    const page = async (cookie, query = '') => fetch(`${base}/admin${query}`, { headers: cookie ? { Cookie: cookie } : {} });
    const csrfOf = html => /name="csrf" value="([^"]+)"/.exec(html)?.[1];
    const submit = (cookie, fields, headers = {}) => fetch(`${base}/admin/scores`, {
        method: 'POST', redirect: 'manual', body: new URLSearchParams(fields),
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: base, ...(cookie ? { Cookie: cookie } : {}), ...headers },
    });
    const putTracks = async (scope, tours, event = '40c3ht', azp = 'console-3ds') => {
        const query = scope ? `?scope=${encodeURIComponent(scope)}` : '';
        const response = await fetch(`${base}/api/tracks/${event}${query}`, {
            method: 'PUT', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${await token(azp)}` }, body: JSON.stringify({ tours }),
        });
        assert.equal(response.status, 200);
        return response.json();
    };
    const submitTracks = (cookie, fields, headers = {}) => fetch(`${base}/admin/tracks`, {
        method: 'POST', redirect: 'manual', body: new URLSearchParams(fields),
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: base, ...(cookie ? { Cookie: cookie } : {}), ...headers },
    });
    return { base, post, sso, login, session, page, csrfOf, submit, databasePath, putTracks, submitTracks };
}
const seedScores = async post => {
    for (const [index, [course, name, ms, scope]] of [
        ['ccchh', 'VIM', 12345, undefined], ['ccchh', 'ABC', 9000, undefined], ['desy', 'XYZ', 50000, undefined],
        ['ccchh', 'LIV', 7777, shop], ['flora', 'FLO', 8888, shop], ['ccchh', 'LOC', 6666, localShop],
        ['ccchh', 'OLD', 5555, 'tickets.hamburg.ccc.de/hackertours/39c3ht'],
    ].entries()) {
        const body = { id: String(index + 1).repeat(32), course, name, ms, achievedAt: nowSeconds - 7200 };
        assert.equal((await post(scope ? { ...body, scope } : body)).status, 201);
    }
};

test('admin: without OIDC configuration the page is unavailable and shows no data', async t => {
    const { base, post } = await fixture(t, { oidcClientId: '', oidcClientSecret: '', sessionSecret: '', appBaseUrl: '' });
    assert.equal((await post()).status, 201);
    const response = await fetch(`${base}/admin`);
    assert.equal(response.status, 503);
    assert.doesNotMatch(await response.text(), /VIM|ccchh/);
    const short = await fixture(t, { oidcClientId: 'a', oidcClientSecret: 'b', sessionSecret: 'too-short', appBaseUrl: 'https://x.example' });
    assert.equal((await fetch(`${short.base}/admin/login`, { redirect: 'manual' })).status, 503);
});

test('admin: every page links the pinned halfmoon stylesheet, and the CSP allows exactly that file', async t => {
    const href = 'https://cdn.jsdelivr.net/npm/halfmoon@2.0.2/css/halfmoon.min.css';
    const integrity = 'sha384-Bt0PtZJL5yeBw7U6csMk6IfpylhusPj+U0rgP3I6bC2dxEP8c14sI8ElG/ydLier';
    const app = await adminApp(t);
    await seedScores(app.post);
    const unconfigured = await fixture(t, { oidcClientId: '', oidcClientSecret: '', sessionSecret: '', appBaseUrl: '' });
    const pages = [
        await app.page(await app.session(adminUser)), await app.page(await app.session(adminUser), '?view=gleise'),
        await app.page(), await app.page(await app.session(plainUser)), await fetch(`${unconfigured.base}/admin`),
    ];
    for (const response of pages) {
        const html = await response.text();
        const nonce = /<style nonce="([^"]+)">/.exec(html)[1];
        assert.equal([...html.matchAll(/<link [^>]*>/g)].length, 1);
        assert.match(html, new RegExp(`<link rel="stylesheet" href="${href.replace(/[./]/g, '\\$&')}" integrity="${integrity.replace(/[+/]/g, '\\$&')}" crossorigin="anonymous">`));
        assert.match(html, new RegExp(`<script nonce="${nonce}">`));
        assert.equal(response.headers.get('content-security-policy'),
            `default-src 'none'; img-src data:; style-src 'nonce-${nonce}' ${href}; script-src 'nonce-${nonce}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`);
        assert.equal(response.headers.get('referrer-policy'), 'same-origin');
    }
});

test('admin: anonymous users and non-admins see no data and cannot change scores', async t => {
    const app = await adminApp(t);
    await seedScores(app.post);
    const anonymous = await app.page();
    assert.equal(anonymous.status, 200);
    const anonymousHtml = await anonymous.text();
    assert.match(anonymousHtml, /href="\/admin\/login"/);
    assert.doesNotMatch(anonymousHtml, /VIM|ccchh|12345|csrf/);
    assert.doesNotMatch(await (await app.page(undefined, '?server=&event=')).text(), /VIM|ccchh/);
    assert.equal((await app.submit(undefined, { id: '1'.repeat(32), action: 'delete', csrf: 'x' })).status, 401);
    // A forged or foreign cookie is no session.
    assert.doesNotMatch(await (await app.page('ht_admin=eyJhbGciOiJub25lIn0.e30.')).text(), /VIM/);

    const plain = await app.session(plainUser);
    const denied = await app.page(plain);
    assert.equal(denied.status, 403);
    const deniedHtml = await denied.text();
    assert.match(deniedHtml, /Not authorised/);
    assert.doesNotMatch(deniedHtml, /VIM|ccchh|12345|<table/);
    const plainCsrf = app.csrfOf(deniedHtml);
    assert.ok(plainCsrf, 'the logout form carries a token');
    assert.equal((await app.submit(plain, { id: '1'.repeat(32), action: 'delete', csrf: plainCsrf })).status, 403);
    assert.equal((await app.submit(plain, { id: '1'.repeat(32), action: 'update', name: 'HAX', time: '0:00.001', csrf: plainCsrf })).status, 403);
    assert.deepEqual((await (await fetch(`${app.base}/api/scores/ccchh`)).json()).map(row => row.name), ['ABC', 'VIM']);
});

test('admin: lists every course of the selected server and event with Berlin times', async t => {
    const app = await adminApp(t);
    await seedScores(app.post);
    const cookie = await app.session(adminUser);
    const response = await app.page(cookie);
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-security-policy'), /default-src 'none'/);
    // same-origin: browsers then send the page's Origin with its forms (no-referrer made it "null", and every
    // edit was refused as cross-site).
    assert.equal(response.headers.get('referrer-policy'), 'same-origin');
    const html = await response.text();
    // Servers: legacy first, then the hosts; the legacy scope is selected by default.
    assert.deepEqual([...html.matchAll(/<select name="server"[^>]*>(.*?)<\/select>/gs)][0][1].match(/<option[^>]*>[^<]*/g),
        ['<option value="" selected>legacy (no scope)', '<option value="127.0.0.1:8345">127.0.0.1:8345', '<option value="tickets.hamburg.ccc.de">tickets.hamburg.ccc.de']);
    assert.deepEqual([...html.matchAll(/<h2>([^<]+)<\/h2>/g)].map(match => match[1]), ['ccchh', 'desy']);
    assert.match(html, /<th>Rank<\/th><th>Name<\/th><th>Time<\/th><th>Platform<\/th>/);
    assert.match(html, /<td>1<\/td>\s*<td class="n"><input[^>]*value="ABC"/);
    assert.match(html, /value="0:09.000"/);
    // 19:20 UTC on 2026-10-25, the day summer time ended: CET, UTC+1.
    assert.match(html, /<td><span class="badge text-bg-secondary">3ds<\/span><\/td><td>2026-10-25 18:20:00<\/td><td>2026-10-25 20:20:00<\/td>/);
    assert.doesNotMatch(html, /LIV|LOC|FLO|OLD/);

    const live = await (await app.page(cookie, `?server=tickets.hamburg.ccc.de&event=${encodeURIComponent('hackertours/40c3ht')}`)).text();
    assert.deepEqual([...live.matchAll(/<h2>([^<]+)<\/h2>/g)].map(match => match[1]), ['ccchh', 'flora']);
    assert.match(live, /value="LIV"/);
    assert.match(live, /<option value="hackertours\/39c3ht">hackertours\/39c3ht<\/option><option value="hackertours\/40c3ht" selected>/);
    assert.doesNotMatch(live, /VIM|LOC|OLD/);
    // An event of another server falls back to the server's first event.
    const fallback = await (await app.page(cookie, '?server=tickets.hamburg.ccc.de&event=nope')).text();
    assert.match(fallback, /value="OLD"/);
    assert.doesNotMatch(fallback, /LIV/);
    // Summer time is UTC+2, and NULL submission times (scores stored before they were recorded) show a dash.
    const db = new DatabaseSync(app.databasePath);
    db.prepare('UPDATE scores SET achievedAt = ?, submittedAt = NULL WHERE name = ?').run(1782907200, 'ABC'); // 2026-07-01 12:00 UTC
    db.close();
    assert.match(await (await app.page(cookie)).text(), /<td>2026-07-01 14:00:00<\/td><td>–<\/td>/);
});

test('admin: edits and deletes scores', async t => {
    const app = await adminApp(t);
    await seedScores(app.post);
    const cookie = await app.session(adminUser);
    const csrf = app.csrfOf(await (await app.page(cookie)).text());
    const edited = await app.submit(cookie, { id: '1'.repeat(32), action: 'update', name: 'neo', time: '0:08.500', csrf });
    assert.equal(edited.status, 303);
    assert.equal(edited.headers.get('location'), '/admin?server=&event=&done=updated');
    assert.deepEqual((await (await fetch(`${app.base}/api/scores/ccchh`)).json()).map(({ name, ms, submittedAt }) => [name, ms, submittedAt]),
        [['NEO', 8500, nowSeconds], ['ABC', 9000, nowSeconds]]);
    assert.equal((await app.submit(cookie, { id: '4'.repeat(32), action: 'update', name: 'L1V', time: '7000', csrf })).headers.get('location'),
        `/admin?server=tickets.hamburg.ccc.de&event=hackertours%2F40c3ht&done=updated`);
    assert.equal((await (await fetch(`${app.base}/api/scores/ccchh?scope=${shop}`)).json())[0].ms, 7000);
    for (const [name, time] of [['ABCD', '0:01.000'], ['', '0:01.000'], ['A B', '0:01.000'], ['ABC', '0:00.000'], ['ABC', '100:00.000'], ['ABC', '1:60.000'], ['ABC', 'soon']]) {
        assert.equal((await app.submit(cookie, { id: '2'.repeat(32), action: 'update', name, time, csrf })).status, 400, `${name} ${time}`);
    }
    assert.equal((await app.submit(cookie, { id: 'f'.repeat(32), action: 'delete', csrf })).status, 404);
    const deleted = await app.submit(cookie, { id: '2'.repeat(32), action: 'delete', csrf });
    assert.equal(deleted.status, 303);
    assert.equal(deleted.headers.get('location'), '/admin?server=&event=&done=deleted');
    assert.deepEqual((await (await fetch(`${app.base}/api/scores/ccchh`)).json()).map(row => row.name), ['NEO']);
    assert.match(await (await app.page(cookie, '?server=&event=&done=deleted')).text(), /Score deleted\./);
});

test('admin: score changes and logout need the session\'s CSRF token from the same origin', async t => {
    const app = await adminApp(t);
    await seedScores(app.post);
    const cookie = await app.session(adminUser);
    const csrf = app.csrfOf(await (await app.page(cookie)).text());
    const other = await app.session(adminUser);
    const otherCsrf = app.csrfOf(await (await app.page(other)).text());
    assert.notEqual(csrf, otherCsrf);
    const remove = { id: '1'.repeat(32), action: 'delete' };
    for (const [fields, headers] of [[remove, {}], [{ ...remove, csrf: '' }, {}], [{ ...remove, csrf: 'guess' }, {}], [{ ...remove, csrf: otherCsrf }, {}],
        [{ ...remove, csrf }, { Origin: 'https://evil.example' }], [{ ...remove, csrf }, { Origin: 'null' }], [{ ...remove, csrf }, { 'Sec-Fetch-Site': 'cross-site' }]]) {
        assert.equal((await app.submit(cookie, fields, headers)).status, 403, JSON.stringify([fields, headers]));
    }
    assert.equal((await app.submit(cookie, { ...remove, csrf }, { 'Content-Type': 'text/plain' })).status, 400);
    assert.equal((await (await fetch(`${app.base}/api/scores/ccchh`)).json()).length, 2);
    assert.equal((await app.submit(cookie, { ...remove, csrf }, { 'Sec-Fetch-Site': 'same-origin' })).status, 303);
    const logout = (fields, headers = {}) => fetch(`${app.base}/admin/logout`, {
        method: 'POST', redirect: 'manual', body: new URLSearchParams(fields),
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: cookie, Origin: app.base, ...headers },
    });
    assert.equal((await logout({ csrf: otherCsrf })).status, 403);
    const out = await logout({ csrf });
    assert.equal(out.status, 303);
    assert.match(out.headers.getSetCookie()[0], /^ht_admin=; Path=\/; HttpOnly; SameSite=Lax; Max-Age=0$/);
});

test('admin: the login checks state, nonce, PKCE, the client and the issuer', async t => {
    const app = await adminApp(t);
    await seedScores(app.post);
    const start = await fetch(`${app.base}/admin/login`, { redirect: 'manual' });
    const target = new URL(start.headers.get('location'));
    assert.equal(target.origin + target.pathname, `${app.sso.issuer}/auth`);
    assert.equal(target.searchParams.get('client_id'), 'highscores-admin');
    assert.equal(target.searchParams.get('redirect_uri'), `${app.base}/admin/callback`);
    assert.equal(target.searchParams.get('code_challenge_method'), 'S256');
    assert.match(target.searchParams.get('scope'), /\bopenid\b/);
    assert.match(start.headers.getSetCookie()[0], /^ht_admin_flow=[^;]+; Path=\/; HttpOnly; SameSite=Lax; Max-Age=600$/);
    const flowCookie = cookieOf(start);
    const { code, state } = app.sso.authorize(target.href, adminUser);
    const callback = (query, cookie = flowCookie) => fetch(`${app.base}/admin/callback?${new URLSearchParams(query)}`, { redirect: 'manual', headers: cookie ? { Cookie: cookie } : {} });
    assert.equal((await callback({ code, state: 'forged' })).status, 400);
    assert.equal((await callback({ code, state }, '')).status, 400);
    assert.equal((await callback({ error: 'access_denied', state })).status, 401);
    // The flow cookie cannot pass as a session.
    assert.equal((await app.page(flowCookie.replace('ht_admin_flow=', 'ht_admin='))).status, 200);
    assert.doesNotMatch(await (await app.page(flowCookie.replace('ht_admin_flow=', 'ht_admin='))).text(), /VIM/);
    for (const overrides of [{ nonce: 'replayed' }, { challenge: 'other' }, { azp: 'another-client' }, { issuer: 'https://evil.example/realms/test' }]) {
        const response = await app.login(adminUser, overrides);
        assert.equal(response.status, 401, JSON.stringify(overrides));
        assert.equal(cookieOf(response), '', JSON.stringify(overrides));
    }
    const good = await app.login(adminUser);
    assert.equal(good.status, 303);
    const sent = app.sso.requests.at(-1);
    assert.equal(sent.client_secret, 'admin-secret');
    assert.ok(sent.code_verifier.length >= 43);
    // Codes are single-use at the provider, and the flow cookie is cleared after the callback.
    assert.match(good.headers.getSetCookie()[0], /^ht_admin_flow=; .*Max-Age=0/);
    assert.match(await (await app.page(cookieOf(good))).text(), /value="VIM"/);
});

test('admin: cookies are Secure and __Host- prefixed for an https base URL', async t => {
    const { base } = await adminFixture(t, { appBaseUrl: 'https://highscores.example/' });
    const start = await fetch(`${base}/admin/login`, { redirect: 'manual' });
    assert.equal(start.status, 302);
    assert.equal(new URL(start.headers.get('location')).searchParams.get('redirect_uri'), 'https://highscores.example/admin/callback');
    assert.match(start.headers.getSetCookie()[0], /^__Host-ht_admin_flow=[^;]+; Path=\/; HttpOnly; SameSite=Lax; Max-Age=600; Secure$/);
});

// A local stand-in for a pretix shop's public widget: an event series (two pages), a single event and broken answers.
async function fakeWidget(t) {
    const requests = [];
    const series = page => page === '2' ?
        { list_type: 'list', has_more_events: false, events: [{ subevent: 7003, name: 'Flora: Tag 2, 10:00 (Deutsch)', date_range: 'Mo, 28. Dezember 2026 10:00' }] } :
        { list_type: 'list', has_more_events: true, events: [
            { subevent: 7001, name: 'Alsterdampfer St. Georg: Tag 1, 16:30 (Deutsch)' },
            { subevent: 7002, name: 'Women’s work in the harbor & <at> sea: Tag 1, 16:30 (English)' },
        ] };
    const server = createServer((req, res) => {
        const url = new URL(req.url, 'http://localhost');
        requests.push(url.pathname + url.search);
        const json = (status, value) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(typeof value === 'string' ? value : JSON.stringify(value)); };
        if (url.searchParams.get('style') !== 'list' || url.searchParams.get('lang') !== 'de') return json(400, {});
        switch (url.pathname) {
            case '/hackertours/40c3ht/widget/product_list': return json(200, series(url.searchParams.get('page')));
            case '/pretix/hackertours/40c3single/widget/product_list':
                return json(200, { items_by_category: [{ items: [{ id: 10, name: 'Day 1: 14:15 – DESY (English)' }, { id: 20, name: 'Day 1: 14:30 – Senderkombinat' }] }] });
            case '/hackertours/broken/widget/product_list': return json(500, {});
            case '/hackertours/garbage/widget/product_list': return json(200, '<html>');
            case '/hackertours/huge/widget/product_list': return json(200, JSON.stringify({ events: [], pad: 'x'.repeat(1100000) }));
            case '/hackertours/redirect/widget/product_list': res.writeHead(302, { Location: 'http://127.0.0.1:1/' }); return res.end();
            default: return json(404, {});
        }
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
    return { origin: `http://127.0.0.1:${server.address().port}`, requests };
}
const wallClock = (day, hour, minute = 0) => Date.UTC(2026, 11, 26 + day, hour, minute) / 1000;
const gleisApp = async t => {
    const widget = await fakeWidget(t);
    const resolved = [];
    const addresses = {
        'internal.example.com': [{ address: '10.1.2.3', family: 4 }],
        'mixed.example.com': [{ address: '93.184.216.34', family: 4 }, { address: '::1', family: 6 }],
        'mapped.example.com': [{ address: '::ffff:127.0.0.1', family: 6 }],
        'cgnat.example.com': [{ address: '100.64.0.1', family: 4 }],
        'ula.example.com': [{ address: 'fd00::1', family: 6 }],
    };
    const app = await adminApp(t, {
        widgetTestOrigins: { 'shop.example': widget.origin },
        // Never reaches DNS: every name resolves to a private address or fails.
        widgetResolver: async hostname => {
            resolved.push(hostname);
            if (addresses[hostname]) return addresses[hostname];
            throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), { code: 'ENOTFOUND' });
        },
    });
    return { ...app, widget, resolved };
};
const gleisPage = async (app, cookie, scope) => {
    const [server, ...rest] = scope.split('/');
    const event = rest.slice(-2).join('/');
    const prefix = rest.slice(0, -2);
    const response = await app.page(cookie, `?${new URLSearchParams({ server: [server, ...prefix].join('/'), event, view: 'gleise' })}`);
    assert.equal(response.status, 200);
    return response.text();
};
const seriesScope = 'shop.example/hackertours/40c3ht';

test('admin Gleise: anonymous users and non-admins see no Gleis map and cannot delete', async t => {
    const app = await gleisApp(t);
    await app.putTracks(seriesScope, [{ id: 7001, startsAt: wallClock(1, 16, 30) }]);
    const query = `?server=shop.example&event=${encodeURIComponent('hackertours/40c3ht')}&view=gleise`;
    const anonymous = await (await app.page(undefined, query)).text();
    assert.doesNotMatch(anonymous, /7001|Gleis 1|Alsterdampfer/);
    const plain = await app.session(plainUser);
    const denied = await app.page(plain, query);
    assert.equal(denied.status, 403);
    const deniedHtml = await denied.text();
    assert.doesNotMatch(deniedHtml, /7001|Gleis 1|Alsterdampfer|<table/);
    const fields = { scope: seriesScope, event: '40c3ht', id: '7001', action: 'delete' };
    assert.equal((await app.submitTracks(undefined, { ...fields, csrf: 'x' })).status, 401);
    assert.equal((await app.submitTracks(plain, { ...fields, csrf: app.csrfOf(deniedHtml) })).status, 403);
    assert.equal((await app.submitTracks(plain, { ...fields, action: 'delete-map', csrf: app.csrfOf(deniedHtml) })).status, 403);
    assert.equal(app.widget.requests.length, 0, 'no title lookup without an admin');
    assert.equal((await (await fetch(`${app.base}/api/tracks/40c3ht?scope=${seriesScope}`)).json()).tracks.length, 1);
});

test('admin Gleise: tours grouped by day with Gleis badges, boards and series titles', async t => {
    const app = await gleisApp(t);
    await app.putTracks(seriesScope, [
        { id: 7001, startsAt: wallClock(1, 16, 30) }, { id: 7002, startsAt: wallClock(1, 16, 30) },
        { id: 7003, startsAt: wallClock(2, 10) }, { id: 7999, startsAt: wallClock(1, 12) },
    ], '40c3ht', 'console-switch');
    const cookie = await app.session(adminUser);
    const html = await gleisPage(app, cookie, seriesScope);
    // The server list includes scopes that only have a Gleis map, and the tab is kept in the selection form.
    assert.match(html, /<option value="shop.example" selected>shop.example<\/option>/);
    assert.match(html, /<input type="hidden" name="view" value="gleise">/);
    assert.match(html, /<a href="[^"]*view=gleise[^"]*" class="nav-link active" aria-current="page">Gleise<\/a>/);
    assert.match(html, /<a href="[^"]*" class="nav-link">Scores<\/a>/);
    assert.deepEqual([...html.matchAll(/<h3>([^<]+)<\/h3>/g)].map(match => match[1]), ['Sun, 27 Dec 2026', 'Mon, 28 Dec 2026']);
    const rows = [...html.matchAll(/<tr><td>(\d\d:\d\d)<\/td><td title="Tour id (\d+)">([^<]*)<\/td><td><span class="badge [\w-]+ gleis g(\d)">Gleis \d<\/span><\/td>\s*<td><span class="badge text-bg-secondary">(\w+)<\/span><\/td><td>([^<]+)<\/td>/g)]
        .map(match => match.slice(1));
    // Start times are the wall-clock seconds as given (not converted); assigned is Europe/Berlin (CET on 2026-10-25).
    assert.deepEqual(rows, [
        ['12:00', '7999', '#7999', '1', 'switch', '2026-10-25 20:20:00'],
        ['16:30', '7001', 'Alsterdampfer St. Georg (Deutsch)', '1', 'switch', '2026-10-25 20:20:00'],
        ['16:30', '7002', 'Women’s work in the harbor &#38; &#60;at&#62; sea (English)', '2', 'switch', '2026-10-25 20:20:00'],
        ['10:00', '7003', 'Flora (Deutsch)', '1', 'switch', '2026-10-25 20:20:00'],
    ]);
    // A departure board per day with one column per Gleis.
    const firstDay = html.slice(html.indexOf('<h3>Sun'), html.indexOf('<h3>Mon'));
    const boards = [...firstDay.matchAll(/<section class="card"><div class="card-header"><h4><span class="badge ([\w-]+) gleis g(\d)">[^<]*<\/span><\/h4><\/div><ol class="list-group list-group-flush">(.*?)<\/ol><\/section>/g)]
        .map(match => [match[2], match[1], [...match[3].matchAll(/<li class="list-group-item" title="Tour id \d+"><time>([^<]+)<\/time>([^<]+)<\/li>/g)].map(li => `${li[1]} ${li[2]}`)]);
    assert.deepEqual(boards, [
        ['1', 'text-bg-primary', ['12:00 #7999', '16:30 Alsterdampfer St. Georg (Deutsch)']],
        ['2', 'text-bg-warning', ['16:30 Women’s work in the harbor &#38; &#60;at&#62; sea (English)']],
    ]);
    assert.match(html, /event series listing/);
    assert.match(html, /gets a new Gleis at the next console report \(PUT\)/);
    assert.deepEqual(app.widget.requests, ['/hackertours/40c3ht/widget/product_list?style=list&lang=de', '/hackertours/40c3ht/widget/product_list?style=list&lang=de&page=2']);
    // Titles are cached.
    await gleisPage(app, cookie, seriesScope);
    assert.equal(app.widget.requests.length, 2);
    // The scores tab of the same scope has no scores, and no lookup happens there.
    assert.match(await (await app.page(cookie, '?server=shop.example&event=hackertours%2F40c3ht')).text(), /No scores for this event\./);
});

test('admin Gleise: titles of a single event and fallbacks to ids when the lookup fails', async t => {
    const app = await gleisApp(t);
    const single = 'shop.example/pretix/hackertours/40c3single';
    await app.putTracks(single, [{ id: 10, startsAt: wallClock(1, 14, 15) }, { id: 20, startsAt: wallClock(1, 14, 30) }]);
    const cookie = await app.session(adminUser);
    const html = await gleisPage(app, cookie, single);
    assert.match(html, /<td title="Tour id 10">Day 1: 14:15 – DESY \(English\)<\/td>/);
    assert.match(html, /<td title="Tour id 20">Day 1: 14:30 – Senderkombinat<\/td>/);
    assert.match(html, /single event listing/);
    for (const [event, reason] of [['broken', /the shop answered HTTP 500/], ['garbage', /no valid JSON/], ['huge', /too large/],
        ['redirect', /HTTP 302/], ['missing', /HTTP 404/]]) {
        const scope = `shop.example/hackertours/${event}`;
        await app.putTracks(scope, [{ id: 7001, startsAt: wallClock(1, 16, 30) }]);
        const fallback = await gleisPage(app, cookie, scope);
        assert.match(fallback, /Tour titles unavailable \(([^)]*)\); showing tour ids only\./, event);
        assert.match(fallback, reason, event);
        assert.match(fallback, /<td title="Tour id 7001">#7001<\/td><td><span class="badge text-bg-primary gleis g1">Gleis 1<\/span>/, event);
    }
    // Legacy maps name no shop.
    await app.putTracks(undefined, [{ id: 5, startsAt: wallClock(1, 9) }]);
    const legacy = await (await app.page(cookie, '?server=&event=&view=gleise')).text();
    assert.match(legacy, /Tour titles unavailable \(the legacy scope names no shop\)/);
    assert.match(legacy, /<td>09:00<\/td><td title="Tour id 5">#5<\/td>/);
});

test('admin Gleise: the title lookup refuses IP literals, local names, other ports and private addresses', async t => {
    const app = await gleisApp(t);
    const cookie = await app.session(adminUser);
    for (const [scope, reason] of [
        ['127.0.0.1:8345/hackertours/40c3ht', /127\.0\.0\.1 is an IP address/],
        ['0x7f.1/hackertours/40c3ht', /is an IP address/],
        ['2130706433.example/hackertours/40c3ht', /ENOTFOUND/],
        ['localhost/hackertours/40c3ht', /localhost is not a public host name/],
        ['pretix.localhost/hackertours/40c3ht', /is not a public host name/],
        ['intranet/hackertours/40c3ht', /intranet is not a public host name/],
        ['shop.example:8443/hackertours/40c3ht', /only shops on the default https port/],
        ['internal.example.com/hackertours/40c3ht', /internal\.example\.com resolves to a private or reserved address/],
        ['mixed.example.com/hackertours/40c3ht', /resolves to a private or reserved address/],
        ['mapped.example.com/hackertours/40c3ht', /resolves to a private or reserved address/],
        ['cgnat.example.com/hackertours/40c3ht', /resolves to a private or reserved address/],
        ['ula.example.com/hackertours/40c3ht', /resolves to a private or reserved address/],
    ]) {
        await app.putTracks(scope, [{ id: 1, startsAt: wallClock(1, 10) }]);
        const html = await gleisPage(app, cookie, scope);
        assert.match(html, reason, scope);
        assert.match(html, /showing tour ids only/, scope);
    }
    // Only names that passed the host checks were resolved, and nothing reached a test origin.
    assert.deepEqual(app.resolved.sort(), ['2130706433.example', 'cgnat.example.com', 'internal.example.com', 'mapped.example.com', 'mixed.example.com', 'ula.example.com']);
    assert.equal(app.widget.requests.length, 0);
    // Scopes that are not in the database are never looked up: the page falls back to a known server.
    await (await app.page(cookie, `?server=evil.example.com&event=${encodeURIComponent('hackertours/40c3ht')}&view=gleise`)).text();
    assert.ok(!app.resolved.includes('evil.example.com'));
});

test('admin Gleise: deleting a tour or a whole map needs the CSRF token and frees the tours for a new Gleis', async t => {
    const app = await gleisApp(t);
    const tours = [{ id: 7001, startsAt: wallClock(1, 16, 30) }, { id: 7002, startsAt: wallClock(1, 16, 30) }, { id: 7003, startsAt: wallClock(2, 10) }];
    await app.putTracks(seriesScope, tours);
    await app.putTracks('shop.example/hackertours/other', tours);
    const cookie = await app.session(adminUser);
    const html = await gleisPage(app, cookie, seriesScope);
    const csrf = app.csrfOf(html);
    assert.match(html, /<form method="post" action="\/admin\/tracks" data-confirm="Delete the Gleis of tour 7001\?[^"]*">/);
    const other = await app.session(adminUser);
    const otherCsrf = app.csrfOf(await (await app.page(other)).text());
    const remove = { scope: seriesScope, event: '40c3ht', id: '7001', action: 'delete' };
    for (const [fields, headers] of [[remove, {}], [{ ...remove, csrf: 'guess' }, {}], [{ ...remove, csrf: otherCsrf }, {}],
        [{ ...remove, csrf }, { Origin: 'https://evil.example' }], [{ ...remove, csrf }, { 'Sec-Fetch-Site': 'cross-site' }]]) {
        assert.equal((await app.submitTracks(cookie, fields, headers)).status, 403, JSON.stringify([fields, headers]));
    }
    for (const fields of [{ ...remove, scope: 'Not A Scope' }, { ...remove, event: '../x' }, { ...remove, id: 'abc' }, { ...remove, id: '' }, { ...remove, action: 'move' }]) {
        assert.equal((await app.submitTracks(cookie, { ...fields, csrf })).status, 400, JSON.stringify(fields));
    }
    assert.equal((await app.submitTracks(cookie, { ...remove, id: '9999', csrf })).status, 404);
    const map = async scope => Object.fromEntries((await (await fetch(`${app.base}/api/tracks/40c3ht?scope=${scope}`)).json()).tracks.map(row => [row.id, row.gleis]));
    assert.deepEqual(await map(seriesScope), { 7001: 1, 7002: 2, 7003: 1 });
    const deleted = await app.submitTracks(cookie, { ...remove, csrf });
    assert.equal(deleted.status, 303);
    assert.equal(deleted.headers.get('location'), '/admin?server=shop.example&event=hackertours%2F40c3ht&view=gleise&done=tour-deleted');
    assert.deepEqual(await map(seriesScope), { 7002: 2, 7003: 1 });
    assert.match(await (await app.page(cookie, deleted.headers.get('location').slice('/admin'.length))).text(), /Gleis assignment deleted\./);
    // The next report assigns the deleted tour again by the usual rule (Gleis 2 is busy at 16:30).
    assert.equal((await app.putTracks(seriesScope, tours)).tracks.find(row => row.id === 7001).gleis, 1);
    const wiped = await app.submitTracks(cookie, { scope: seriesScope, event: '40c3ht', action: 'delete-map', csrf });
    assert.equal(wiped.status, 303);
    assert.equal(wiped.headers.get('location'), '/admin?server=shop.example&event=hackertours%2F40c3ht&view=gleise&done=map-deleted');
    assert.deepEqual(await map(seriesScope), {});
    assert.equal((await app.submitTracks(cookie, { scope: seriesScope, event: '40c3ht', action: 'delete-map', csrf })).status, 404);
    // Other scopes keep their maps.
    assert.deepEqual(await map('shop.example/hackertours/other'), { 7001: 1, 7002: 2, 7003: 1 });
});

test('admin Gleise: public address and widget URL checks', () => {
    for (const address of ['212.12.48.125', '8.8.8.8', '172.32.0.1', '2a00:14b0:4200:3000:125::1', '2606:4700::1', '::ffff:8.8.8.8']) {
        assert.equal(publicAddress(address), true, address);
    }
    for (const address of ['0.0.0.0', '10.0.0.1', '100.64.1.1', '127.0.0.1', '169.254.169.254', '172.16.0.1', '192.168.1.1', '224.0.0.1',
        '255.255.255.255', '::', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:10.0.0.1', '64:ff9b::a00:1', '2002:7f00:1::',
        'fd12::1', 'fe80::1', 'ff02::1', 'not-an-address']) {
        assert.equal(publicAddress(address), false, address);
    }
    assert.equal(widgetUrl('tickets.hamburg.ccc.de/hackertours/40c3ht').url.href,
        'https://tickets.hamburg.ccc.de/hackertours/40c3ht/widget/product_list?style=list&lang=de');
    assert.equal(widgetUrl('shop.example/pretix/~sub/org/event').url.href, 'https://shop.example/pretix/~sub/org/event/widget/product_list?style=list&lang=de');
    assert.throws(() => widgetUrl('shop.example/../org/event'), /no shop path/);
    assert.throws(() => widgetUrl('shop.example/org'), /no shop path/);
    assert.throws(() => widgetUrl('shop.example:443x/org/event'), /no valid host/);
});

// A fake CCC hub API (v2): the assembly by slug and its badges over two pages, with hostile names and image URLs.
const hubToken = 'test-hub-token';
const assemblyId = '0f7d0b92-1660-4734-bdc2-af95b62001b9';
const hubBadges = {
    alster: { id: '11111111-1111-4111-8111-111111111111', name: 'Alsterdampfer St. Georg', state: 'public', image: { url: 'https://usercontent.example/badges/alster.png', width: 256, height: 256 } },
    alsterLong: { id: '22222222-2222-4222-8222-222222222222', name: 'Hackertours: Alsterdampfer St. Georg special', state: 'hidden', image: { url: 'https://usercontent.example/badges/special.png', width: 512, height: 512 } },
    flora: { id: '33333333-3333-4333-8333-333333333333', name: 'Flora <script>alert(1)</script> & "quotes"', state: 'public', image: { url: 'javascript:alert(1)' } },
    harbor: { id: '44444444-4444-4444-8444-444444444444', name: 'Women’s work in the harbor & <at> sea', state: 'public', image: { url: 'http://usercontent.example/badges/harbor.png' } },
    elsewhere: { id: '55555555-5555-4555-8555-555555555555', name: 'Elsewhere', state: 'public', image: { url: 'https://elsewhere.example/e.png' } },
    broken: { id: 'not-a-uuid', name: 'Broken', state: 'public', image: null },
};
async function fakeHub(t) {
    const hub = { requests: [], authorizations: new Set(), down: false };
    const pages = [[hubBadges.alster, hubBadges.alsterLong, hubBadges.flora], [hubBadges.harbor, hubBadges.elsewhere, hubBadges.broken]];
    const server = createServer((req, res) => {
        const url = new URL(req.url, 'http://localhost');
        hub.requests.push(url.pathname + url.search);
        hub.authorizations.add(req.headers.authorization);
        const json = (status, value) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(value)); };
        if (hub.down) return json(503, { errors: [] });
        if (req.headers.authorization !== `Bearer ${hubToken}`) return json(401, { errors: [{ code: 'unauthenticated' }] });
        if (url.pathname === '/congress/2026/assemblies/' && url.searchParams.get('slug') === 'hackertours') {
            return json(200, { data: [{ id: assemblyId, slug: 'hackertours', name: 'Hackertours' }], pagination: { page: 1, page_size: 25, total: 1 } });
        }
        if (url.pathname === '/congress/2026/badges/' && url.searchParams.get('assemblyID') === assemblyId) {
            const page = Number(url.searchParams.get('page'));
            return json(200, { data: pages[page - 1] ?? [], pagination: { page, page_size: 3, total: 6 } });
        }
        json(404, {});
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
    return Object.assign(hub, { apiUrl: `http://127.0.0.1:${server.address().port}/congress/2026` });
}
const hubApp = async (t, options = {}) => {
    const hub = await fakeHub(t);
    const clock = { now: nowSeconds * 1000 };
    const widget = await fakeWidget(t);
    const app = await adminApp(t, {
        widgetTestOrigins: { 'shop.example': widget.origin }, now: () => clock.now,
        hubApiUrl: hub.apiUrl, hubToken, hubAssembly: 'hackertours', hubMediaOrigin: 'https://usercontent.example', ...options,
    });
    const tracks = async () => Object.fromEntries((await (await fetch(`${app.base}/api/tracks/40c3ht?scope=${seriesScope}`)).json()).tracks
        .map(({ id, badgeId, badgeImage }) => [id, [badgeId, badgeImage]]));
    const submitBadge = (cookie, fields, headers = {}) => fetch(`${app.base}/admin/badges`, {
        method: 'POST', redirect: 'manual', body: new URLSearchParams(fields),
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: app.base, ...(cookie ? { Cookie: cookie } : {}), ...headers },
    });
    return { ...app, hub, clock, widget, tracks, submitBadge };
};
const seriesTours = [{ id: 7001, startsAt: wallClock(1, 16, 30) }, { id: 7002, startsAt: wallClock(1, 16, 30) },
    { id: 7003, startsAt: wallClock(2, 10) }, { id: 7999, startsAt: wallClock(1, 12) }];

test('hub badges: tour keys follow the consoles\' title rules, and only https image URLs are kept', () => {
    for (const [name, title] of [
        ['Alsterdampfer St. Georg: Tag 1, 16:30 (Deutsch)', 'Alsterdampfer St. Georg'],
        ['Alster Steamer St. Georg: Day 1, 16:30 (English)', 'Alster Steamer St. Georg'],
        ['Alsterdampfer St. Georg (Deutsch)', 'Alsterdampfer St. Georg'],
        ['Day 1: 14:15 – DESY (English)', 'DESY'],
        ['Day 1: 14:30 – Senderkombinat', 'Senderkombinat'],
        ['  Chaos (Computer) Club  ', 'Chaos (Computer) Club'],
    ]) assert.equal(tourTitle(name), title, name);
    assert.equal(tourKey('Flora: Tag 2, 10:00 (Deutsch)'), 'flora');
    const hub = createHub({ apiUrl: 'https://api.example/congress/2026', token: 'x', assembly: 'y' });
    assert.equal(hub.imageUrl('https://cdn.example/a.png'), 'https://cdn.example/a.png');
    assert.equal(hub.imageUrl('/media/a.png'), 'https://api.example/media/a.png');
    for (const bad of ['http://cdn.example/a.png', 'javascript:alert(1)', 'data:image/png;base64,AA', 'https://user:pw@cdn.example/a.png',
        `https://cdn.example/${'a'.repeat(260)}`, 42, null]) assert.equal(hub.imageUrl(bad), undefined, String(bad));
    assert.equal(createHub({ token: 'x' }).enabled, false);
    assert.equal(createHub({ assembly: 'y' }).enabled, false);
});

test('hub badges: off without HUB_API_TOKEN and HUB_ASSEMBLY', async t => {
    const app = await gleisApp(t);
    await app.putTracks(seriesScope, seriesTours);
    assert.ok((await (await fetch(`${app.base}/api/tracks/40c3ht?scope=${seriesScope}`)).json()).tracks.every(row => Object.keys(row).length === 3));
    const cookie = await app.session(adminUser);
    const html = await gleisPage(app, cookie, seriesScope);
    assert.match(html, /<h2 id="badges">Badges<\/h2><div class="alert alert-secondary" role="status">Hub badges are off: set HUB_API_TOKEN and HUB_ASSEMBLY/);
    assert.doesNotMatch(html, /action="\/admin\/badges"/);
    const response = await fetch(`${app.base}/admin/badges`, {
        method: 'POST', redirect: 'manual', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: app.base, Cookie: cookie },
        body: new URLSearchParams({ csrf: app.csrfOf(html), scope: seriesScope, event: '40c3ht', tour: 'flora', badge: 'none' }),
    });
    assert.equal(response.status, 409);
});

test('hub badges: listed once per 5 minutes and matched by name into the tracks map', async t => {
    const app = await hubApp(t);
    const put = await app.putTracks(seriesScope, seriesTours);
    const { alster, flora, harbor } = hubBadges;
    // 7001 matches the shortest name containing its title; Flora's javascript: image and the harbor's http image are
    // dropped; 7999 has no title in the shop and so no badge.
    const expected = { 7001: [alster.id, alster.image.url], 7002: [harbor.id, undefined], 7003: [flora.id, undefined], 7999: [undefined, undefined] };
    assert.deepEqual(Object.fromEntries(put.tracks.map(({ id, badgeId, badgeImage }) => [id, [badgeId, badgeImage]])), expected);
    assert.deepEqual(Object.keys(put.tracks.find(row => row.id === 7001)), ['id', 'startsAt', 'gleis', 'badgeId', 'badgeImage']);
    assert.ok(!put.tracks.some(row => 'badge' in row), 'the QR text stays the consoles\' job');
    assert.deepEqual(await app.tracks(), expected);
    assert.deepEqual(app.hub.requests, [
        '/congress/2026/assemblies/?slug=hackertours',
        `/congress/2026/badges/?assemblyID=${assemblyId}&pageSize=100&page=1&sortBy=name`,
        `/congress/2026/badges/?assemblyID=${assemblyId}&pageSize=100&page=2&sortBy=name`,
    ]);
    assert.deepEqual([...app.hub.authorizations], [`Bearer ${hubToken}`]);
    // Cached for 5 minutes; the assembly id is kept for good.
    app.clock.now += 299000;
    await app.tracks();
    assert.equal(app.hub.requests.length, 3);
    app.clock.now += 2000;
    assert.deepEqual(await app.tracks(), expected);
    assert.deepEqual(app.hub.requests.slice(3).map(path => path.split('?')[0]), ['/congress/2026/badges/', '/congress/2026/badges/']);
    // Other scopes without titles get no badges; the legacy scope names no shop.
    await app.putTracks(undefined, [{ id: 7001, startsAt: wallClock(1, 9) }]);
    assert.deepEqual(Object.keys((await (await fetch(`${app.base}/api/tracks/40c3ht`)).json()).tracks[0]), ['id', 'startsAt', 'gleis']);
});

test('hub badges: the admin section saves on change, with the CSRF token, for admins only', async t => {
    const app = await hubApp(t);
    await app.putTracks(seriesScope, seriesTours);
    const cookie = await app.session(adminUser);
    const html = await gleisPage(app, cookie, seriesScope);
    const csrf = app.csrfOf(html);
    const nonce = /<style nonce="([^"]+)">/.exec(html)[1];
    const response = await app.page(cookie, `?${new URLSearchParams({ server: 'shop.example', event: 'hackertours/40c3ht', view: 'gleise' })}`);
    assert.match(response.headers.get('content-security-policy'), new RegExp(`^default-src 'none'; img-src data: https://usercontent\\.example; style-src 'nonce-[^']+' `));
    assert.equal(response.headers.get('referrer-policy'), 'same-origin');
    assert.match(html, /5 badges of the assembly from the CCC hub \(cached for 5 minutes\)/);
    const rows = [...html.matchAll(/<tr><td><code>([^<]+)<\/code><\/td><td>([^<]+)<\/td>\s*<td><form [^>]*action="\/admin\/badges"[^>]*>(.*?)<\/form><\/td><td>(.*?)<\/td><\/tr>/gs)];
    assert.deepEqual(rows.map(row => [row[1], row[2]]), [
        ['40c3ht', 'Alsterdampfer St. Georg'], ['40c3ht', 'Flora'], ['40c3ht', 'Women’s work in the harbor &#38; &#60;at&#62; sea'],
    ]);
    const [alsterRow, floraRow, harborRow] = rows;
    assert.match(alsterRow[3], /<input type="hidden" name="tour" value="alsterdampfer st. georg">/);
    assert.match(alsterRow[3], new RegExp(`<input type="hidden" name="csrf" value="${csrf}">`));
    assert.match(alsterRow[3], /<select name="badge" class="form-select form-select-sm badge-select" data-autosubmit aria-label="Badge of Alsterdampfer St. Georg">/);
    assert.match(alsterRow[3], /<option value="auto" selected>Name match: Alsterdampfer St. Georg<\/option><option value="none">None<\/option>/);
    assert.match(alsterRow[3], /<option value="22222222-2222-4222-8222-222222222222">Hackertours: Alsterdampfer St. Georg special \(hidden\)<\/option>/);
    assert.match(alsterRow[3], /<button class="btn btn-sm btn-primary" data-nojs>Save<\/button>/);
    assert.match(alsterRow[4], /^<img src="https:\/\/usercontent\.example\/badges\/alster\.png" alt="Alsterdampfer St\. Georg" width="64" height="64"/);
    // Hub values are escaped everywhere; the dropped image shows none.
    assert.match(floraRow[3], /Name match: Flora &#60;script&#62;alert\(1\)&#60;\/script&#62; &#38; &#34;quotes&#34;<\/option>/);
    assert.doesNotMatch(html, /<script>alert|javascript:|http:\/\/usercontent/);
    assert.match(floraRow[4], /^<span class="text-body-secondary">–<\/span>$/);
    assert.match(harborRow[3], /Name match: Women’s work in the harbor &#38; &#60;at&#62; sea</);
    assert.match(html, new RegExp(`<script nonce="${nonce}">[^<]*select\\[data-autosubmit\\][^<]*requestSubmit[^<]*\\[data-nojs\\][^<]*b\\.hidden = true`));
    // Anonymous users and non-admins can neither see nor change badges.
    const choose = { scope: seriesScope, event: '40c3ht', tour: 'alsterdampfer st. georg', badge: hubBadges.alsterLong.id };
    const anonymous = await (await app.page(undefined, '?view=gleise')).text();
    assert.doesNotMatch(anonymous, /Alsterdampfer|admin\/badges/);
    assert.equal((await app.submitBadge(undefined, { ...choose, csrf })).status, 401);
    const plain = await app.session(plainUser);
    const denied = await app.page(plain, '?view=gleise');
    assert.equal(denied.status, 403);
    assert.equal((await app.submitBadge(plain, { ...choose, csrf: app.csrfOf(await denied.text()) })).status, 403);
    // The CSRF token and the same-origin check.
    for (const [fields, headers] of [[choose, {}], [{ ...choose, csrf: 'guess' }, {}], [{ ...choose, csrf }, { Origin: 'https://evil.example' }],
        [{ ...choose, csrf }, { 'Sec-Fetch-Site': 'cross-site' }]]) {
        assert.equal((await app.submitBadge(cookie, fields, headers)).status, 403, JSON.stringify([fields, headers]));
    }
    for (const fields of [{ ...choose, badge: 'nope' }, { ...choose, tour: '' }, { ...choose, tour: 'Upper Case' }, { ...choose, event: '../x' },
        { ...choose, scope: 'Not A Scope' }, { ...choose, tour: 'x'.repeat(201) }]) {
        assert.equal((await app.submitBadge(cookie, { ...fields, csrf })).status, 400, JSON.stringify(fields));
    }
    assert.equal((await app.submitBadge(cookie, { ...choose, event: 'unknown', csrf })).status, 404);
    assert.equal((await app.tracks())[7001][0], hubBadges.alster.id);
    // An admin's choice overrides the name match for every date of the tour; "none" removes the badge; "auto" resets.
    const saved = await app.submitBadge(cookie, { ...choose, csrf });
    assert.equal(saved.status, 303);
    assert.equal(saved.headers.get('location'), '/admin?server=shop.example&event=hackertours%2F40c3ht&view=gleise&done=badge-saved#badges');
    assert.deepEqual((await app.tracks())[7001], [hubBadges.alsterLong.id, hubBadges.alsterLong.image.url]);
    const after = await (await app.page(cookie, saved.headers.get('location').slice('/admin'.length).replace(/#.*/, ''))).text();
    assert.match(after, /Badge saved\./);
    assert.match(after, /<option value="auto">Name match: Alsterdampfer St. Georg<\/option><option value="none">None<\/option>/);
    assert.match(after, /<option value="22222222-2222-4222-8222-222222222222" selected>/);
    assert.match(after, /<img src="https:\/\/usercontent\.example\/badges\/special\.png"/);
    assert.equal((await app.submitBadge(cookie, { ...choose, tour: 'flora', badge: 'none', csrf })).status, 303);
    assert.deepEqual((await app.tracks())[7003], [undefined, undefined]);
    assert.match(await gleisPage(app, cookie, seriesScope), /<option value="none" selected>None<\/option>/);
    assert.equal((await app.submitBadge(cookie, { ...choose, badge: 'auto', csrf })).status, 303);
    assert.equal((await app.submitBadge(cookie, { ...choose, tour: 'flora', badge: 'auto', csrf })).status, 303);
    assert.deepEqual(await app.tracks(), { 7001: [hubBadges.alster.id, hubBadges.alster.image.url], 7002: [hubBadges.harbor.id, undefined],
        7003: [hubBadges.flora.id, undefined], 7999: [undefined, undefined] });
    // A badge on another host is passed to the consoles but not rendered (the CSP allows only the hub's media host).
    assert.equal((await app.submitBadge(cookie, { ...choose, badge: hubBadges.elsewhere.id, csrf })).status, 303);
    assert.deepEqual((await app.tracks())[7001], [hubBadges.elsewhere.id, 'https://elsewhere.example/e.png']);
    assert.match(await gleisPage(app, cookie, seriesScope), /image on elsewhere\.example, not shown/);
});

test('hub badges: a hub that is down leaves the badges out, keeps the last list and never logs the token', async t => {
    const warnings = [];
    const warn = console.warn;
    console.warn = (...args) => warnings.push(args.join(' '));
    t.after(() => { console.warn = warn; });
    const app = await hubApp(t);
    app.hub.down = true;
    await app.putTracks(seriesScope, seriesTours);
    assert.deepEqual(await app.tracks(), { 7001: [undefined, undefined], 7002: [undefined, undefined], 7003: [undefined, undefined], 7999: [undefined, undefined] });
    const cookie = await app.session(adminUser);
    const html = await gleisPage(app, cookie, seriesScope);
    assert.match(html, /Hub badges unavailable \(the hub answered HTTP 503\)\./);
    assert.match(html, /<option value="auto" selected>Name match: none<\/option>/);
    // An admin's choice still names the badge id while the hub is down.
    assert.equal((await app.submitBadge(cookie, { csrf: app.csrfOf(html), scope: seriesScope, event: '40c3ht', tour: 'flora', badge: hubBadges.flora.id })).status, 303);
    assert.deepEqual((await app.tracks())[7003], [hubBadges.flora.id, undefined]);
    assert.match(await gleisPage(app, cookie, seriesScope), new RegExp(`<option value="${hubBadges.flora.id}" selected>Unknown badge ${hubBadges.flora.id}</option>`));
    // Back up after the 1-minute failure cache; a later outage keeps the last good list.
    app.hub.down = false;
    app.clock.now += 61000;
    assert.deepEqual((await app.tracks())[7001], [hubBadges.alster.id, hubBadges.alster.image.url]);
    app.hub.down = true;
    app.clock.now += 301000;
    assert.deepEqual((await app.tracks())[7001], [hubBadges.alster.id, hubBadges.alster.image.url]);
    assert.match(await gleisPage(app, cookie, seriesScope), /Hub badges unavailable \(the hub answered HTTP 503\); showing the last list\./);
    // An unreachable hub and a wrong token fail the same way.
    const unreachable = await hubApp(t, { hubApiUrl: 'http://127.0.0.1:1/congress/2026' });
    await unreachable.putTracks(seriesScope, seriesTours);
    assert.deepEqual((await unreachable.tracks())[7001], [undefined, undefined]);
    const wrong = await hubApp(t, { hubToken: 'wrong-token' });
    await wrong.putTracks(seriesScope, seriesTours);
    assert.deepEqual((await wrong.tracks())[7001], [undefined, undefined]);
    assert.ok(warnings.some(line => /the hub is unreachable/.test(line)));
    assert.ok(warnings.some(line => /HTTP 401/.test(line)));
    assert.ok(!warnings.some(line => line.includes(hubToken) || line.includes('wrong-token')), 'no token in the log');
});
