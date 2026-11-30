import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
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
