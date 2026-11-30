import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, rmSync } from 'node:fs';
import { generateKeyPair, exportJWK, createLocalJWKSet, SignJWT } from 'jose';
import { DatabaseSync } from 'node:sqlite';
import { createApp } from './main.js';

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

test('reject malformed submissions and invalid limits without inserting rows', async t => {
    const { base, post } = await fixture(t);
    const cases = [null, [], 1, {}, { ...valid, extra: true }, { ...valid, platform: '3ds' },
        ...['', 'abcd', 12].map(id => ({ ...valid, id })),
        ...['UPPER', '../oops', 'a'.repeat(32), null].map(course => ({ ...valid, course })),
        ...['', 'abcd', 'abc', 'A B', '😀', 1].map(name => ({ ...valid, name })),
        ...[0, 6000000, 1.5, '12345', null].map(ms => ({ ...valid, ms })),
        ...[0, 1577836799, nowSeconds + 301, 1.5, '1792956000'].map(achievedAt => ({ ...valid, achievedAt }))];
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
    assert.deepEqual(gleisOf(map), { 10: 1, 20: 2, 21: 1, 30: 1, 31: 2, 40: 1 });
    // The Switch reports the same list plus a new evening slot and a moved Flora: nothing announced changes.
    const second = await (await put([...day.slice(0, 5), { id: 40, startsAt: at(15, 30) }, { id: 50, startsAt: at(17) }], 'console-switch')).json();
    assert.deepEqual(gleisOf(second), { ...gleisOf(map), 50: 2 });
    assert.equal(second.tracks.find(row => row.id === 40).startsAt, at(15, 30));
    // A slot inserted before announced ones goes to the Gleis idle longest at its own start time.
    assert.equal(gleisOf(await (await put([{ id: 60, startsAt: at(14, 20) }])).json())[60], 2);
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
async function adminApp(t) {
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
        sessionSecret: 'test-session-secret-of-at-least-32-characters', appBaseUrl: `http://127.0.0.1:${port}`,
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
    return { base, post, sso, login, session, page, csrfOf, submit, databasePath };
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
    const html = await response.text();
    // Servers: legacy first, then the hosts; the legacy scope is selected by default.
    assert.deepEqual([...html.matchAll(/<select name="server"[^>]*>(.*?)<\/select>/gs)][0][1].match(/<option[^>]*>[^<]*/g),
        ['<option value="" selected>legacy (no scope)', '<option value="127.0.0.1:8345">127.0.0.1:8345', '<option value="tickets.hamburg.ccc.de">tickets.hamburg.ccc.de']);
    assert.deepEqual([...html.matchAll(/<h2>([^<]+)<\/h2>/g)].map(match => match[1]), ['ccchh', 'desy']);
    assert.match(html, /<th>Rank<\/th><th>Name<\/th><th>Time<\/th><th>Platform<\/th>/);
    assert.match(html, /<td>1<\/td>\s*<td class="n"><input[^>]*value="ABC"/);
    assert.match(html, /value="0:09.000"/);
    // 19:20 UTC on 2026-10-25, the day summer time ended: CET, UTC+1.
    assert.match(html, /<td>3ds<\/td><td>2026-10-25 18:20:00<\/td><td>2026-10-25 20:20:00<\/td>/);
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
