// CCC hub badges for the departure boards: the badge list of the Hackertours assembly (hub API v2, read with a bearer
// token), the tour key that badges are mapped by, and the match of a tour to its badge (an admin's choice first, else
// the first badge whose name contains the tour's title). Hub data is untrusted: only UUIDs, bounded names and https
// image URLs are kept, and every value is escaped where it is rendered.

export const defaultHubApiUrl = 'https://api.events.ccc.de/congress/2026';
// The hub serves uploaded files (badge images) from this host; its own CSP names it in img-src.
export const defaultHubMediaOrigin = 'https://usercontent.events.ccc.de';
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const validBadgeId = id => typeof id === 'string' && uuidPattern.test(id);
export const maxImageUrl = 256; // the consoles drop longer badgeImage URLs (3DS BOARD_BADGE_IMAGE_MAX)
const maxTourKey = 200;
const languages = new Set(['en', 'english', 'englisch', 'de', 'german', 'deutsch', 'de/en', 'en/de']);

// A tour's title as the consoles show it (common/overview.cpp): without the trailing language "(Deutsch)", a series
// date's ": Tag 1, 16:30" and a single event's "Day 1: 14:15 –" prefix.
export const tourTitle = name => {
    let text = String(name ?? '').replace(/\s+/g, ' ').trim();
    const language = /^(.*) \(([^()]*)\)$/.exec(text);
    if (language && languages.has(language[2].toLowerCase())) text = language[1].trim();
    const day = Math.max(text.lastIndexOf(': Day '), text.lastIndexOf(': Tag '));
    if (day > 0) text = text.slice(0, day).trim();
    text = text.replace(/^(?:Day|Tag) [0-9]+\s*:\s*/, '').replace(/^[0-9]{2}:[0-9]{2}\s*(?:[–—-]\s*)?/, '');
    return text.slice(0, maxTourKey);
};
// The mapping key: every date of a tour shares it.
export const tourKey = name => tourTitle(name).toLowerCase();
export const validTourKey = key => typeof key === 'string' && key.length >= 1 && key.length <= maxTourKey &&
    key === key.trim().toLowerCase() && !/[\u0000-\u001f]/.test(key);

// The badge a name match picks: of the badges whose name contains the key, the shortest name (then name, then id).
export const nameMatch = (key, badges) => {
    if (!key) return undefined;
    return badges.filter(badge => badge.name.toLowerCase().includes(key))
        .sort((a, b) => a.name.length - b.name.length || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0) || (a.id < b.id ? -1 : 1))[0];
};
// overrides: Map(tour key → badge id, '' for "no badge"). Returns { source: 'admin' | 'none' | 'name', id?, badge? }.
export const resolveBadge = (key, overrides, badges) => {
    if (overrides.has(key)) {
        const id = overrides.get(key);
        if (!id) return { source: 'none' };
        return { source: 'admin', id, badge: badges.find(badge => badge.id === id) };
    }
    const badge = nameMatch(key, badges);
    return badge ? { source: 'name', id: badge.id, badge } : { source: 'name' };
};

export function createHub({
    apiUrl = defaultHubApiUrl, token, assembly, mediaOrigin = defaultHubMediaOrigin, now = () => Date.now(),
    ttl = 300000, failureTtl = 60000, timeout = 5000, maxBytes = 2097152, maxPages = 10,
} = {}) {
    const base = String(apiUrl || defaultHubApiUrl).replace(/\/+$/, '');
    const enabled = Boolean(token && assembly);
    let media;
    try { media = new URL(mediaOrigin || defaultHubMediaOrigin).origin; } catch { media = defaultHubMediaOrigin; }
    // An image URL is kept only as an absolute https URL (a relative path is resolved against the API URL).
    const imageUrl = value => {
        if (typeof value !== 'string' || value.length > 1024) return undefined;
        let url;
        try { url = new URL(value, `${base}/`); } catch { return undefined; }
        if (url.protocol !== 'https:' || url.username || url.password || url.href.length > maxImageUrl) return undefined;
        return url.href;
    };
    const getJson = async (path, params, signal) => {
        const url = new URL(`${base}${path}`);
        for (const [name, value] of Object.entries(params)) url.searchParams.set(name, String(value));
        let response;
        try {
            // No redirects: the token goes to the configured API only.
            response = await fetch(url, {
                signal, redirect: 'error',
                headers: { Authorization: `Bearer ${token}`, Accept: 'application/json', 'User-Agent': 'hackertours-highscores' },
            });
        } catch (error) {
            throw new Error(signal.aborted ? 'the hub did not answer in time' : 'the hub is unreachable');
        }
        if (response.status !== 200) {
            await response.body?.cancel().catch(() => {});
            throw new Error(`the hub answered HTTP ${response.status}`);
        }
        if (Number(response.headers.get('content-length')) > maxBytes) {
            await response.body?.cancel().catch(() => {});
            throw new Error('the hub\'s answer is too large');
        }
        const chunks = [];
        let size = 0;
        try {
            for await (const chunk of response.body) {
                size += chunk.length;
                if (size > maxBytes) throw new Error('the hub\'s answer is too large');
                chunks.push(chunk);
            }
        } catch (error) {
            throw new Error(error.message === 'the hub\'s answer is too large' ? error.message :
                signal.aborted ? 'the hub did not answer in time' : 'the hub\'s answer broke off');
        }
        try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
        catch { throw new Error('the hub sent no valid JSON'); }
    };
    let assemblyId = validBadgeId(assembly) ? assembly.toLowerCase() : undefined;
    const load = async () => {
        const signal = AbortSignal.timeout(timeout);
        if (!assemblyId) {
            const found = await getJson('/assemblies/', { slug: assembly }, signal);
            const match = Array.isArray(found?.data) ? found.data.find(entry => entry?.slug === assembly) : undefined;
            if (!validBadgeId(match?.id)) throw new Error('the hub lists no assembly with that slug');
            assemblyId = match.id.toLowerCase();
        }
        const badges = new Map();
        for (let page = 1; page <= maxPages; page++) {
            const answer = await getJson('/badges/', { assemblyID: assemblyId, pageSize: 100, page, sortBy: 'name' }, signal);
            if (!Array.isArray(answer?.data)) throw new Error('the hub\'s answer lists no badges');
            for (const entry of answer.data) {
                if (!validBadgeId(entry?.id) || typeof entry.name !== 'string' || !entry.name.trim()) continue;
                const id = entry.id.toLowerCase();
                badges.set(id, {
                    id, name: entry.name.replace(/\s+/g, ' ').trim().slice(0, 200),
                    state: typeof entry.state === 'string' ? entry.state.slice(0, 40) : '',
                    image: imageUrl(entry.image?.url),
                });
            }
            const info = answer.pagination;
            if (!answer.data.length || !Number.isSafeInteger(info?.total) || !Number.isSafeInteger(info?.page_size) ||
                info.total <= page * info.page_size) break;
        }
        return [...badges.values()].sort((a, b) => a.name.localeCompare(b.name, 'en') || (a.id < b.id ? -1 : 1));
    };
    // The cached list: { badges, error?, stale? }. A failed refresh keeps the last good list (stale) and retries after
    // failureTtl. Never rejects.
    let current = { badges: [] };
    let good = false;
    let expires = 0;
    let pending;
    const badges = () => {
        if (!enabled) return Promise.resolve({ badges: [], error: 'off' });
        if (pending) return pending;
        if (expires > now()) return Promise.resolve(current);
        pending = load().then(list => {
            current = { badges: list };
            good = true;
            expires = now() + ttl;
        }, error => {
            const message = error.message || 'the hub lookup failed';
            console.warn(`Hub badge list: ${message}`);
            current = { badges: good ? current.badges : [], error: message, stale: good };
            expires = now() + failureTtl;
        }).then(() => { pending = undefined; return current; });
        return pending;
    };
    return { enabled, mediaOrigin: media, badges, imageUrl };
}
