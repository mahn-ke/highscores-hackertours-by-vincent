const score = {
    type: 'object', additionalProperties: false, required: ['name', 'ms', 'platform', 'achievedAt', 'submittedAt'],
    properties: {
        name: { type: 'string', pattern: '^[A-Z0-9._-]{1,3}$' },
        ms: { type: 'integer', minimum: 1, maximum: 5999999 },
        platform: { type: 'string', enum: ['3ds', 'xbox', 'switch', 'gba'] },
        achievedAt: { type: 'integer', minimum: 1577836800, description: 'Unix seconds; no later than server time + 14 hours + 300 seconds (the 3DS clock runs on local time, without a time zone).' },
        submittedAt: { type: 'integer', nullable: true, description: 'Server receive time of the first submission, Unix seconds; null for scores stored before it was recorded. Clients must ignore fields they do not know.' },
    },
};
const scope = {
    type: 'string', maxLength: 200, pattern: '^[a-z0-9.-]+(?::[0-9]{1,5})?(?:/[a-z0-9._~-]+)*/[a-z0-9._-]+/[a-z0-9._-]+$',
    description: 'Pretix shop and event, <host>[:<port>][<path prefix>]/<organizer>/<event>, lowercase, e.g. tickets.hamburg.ccc.de/hackertours/40c3ht. Omit it for the legacy scope of apps released before scopes.',
};
const scopeQuery = { name: 'scope', in: 'query', schema: scope, description: 'At most once. Omit it for the legacy scope (requests of older apps); every scope has its own data.' };
const submission = {
    type: 'object', additionalProperties: false, required: ['id', 'course', 'name', 'ms', 'achievedAt'],
    properties: {
        id: { type: 'string', pattern: '^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12})$', description: 'Client-generated UUID or 32 hex digits; case and hyphens normalized.' },
        course: { type: 'string', pattern: '^[a-z0-9_-]{1,31}$', description: 'Racemap venue ID shared by the console ports.' },
        name: score.properties.name, ms: score.properties.ms, achievedAt: score.properties.achievedAt,
        scope: { ...scope, description: `Optional. ${scope.description}` },
    },
};
const track = {
    type: 'object', additionalProperties: false, required: ['id', 'startsAt'],
    properties: {
        id: { type: 'integer', minimum: 0, maximum: 9007199254740991, description: 'Pretix item id of the tour slot.' },
        startsAt: { type: 'integer', minimum: 1577836800, maximum: 4102444800, description: 'Departure as the consoles\' local wall-clock seconds since 1970 (no time zone).' },
    },
};
const tourList = {
    type: 'object', additionalProperties: false, required: ['tours'],
    properties: { tours: { type: 'array', maxItems: 300, items: track, description: 'Ids must be unique.' } },
};
const trackMap = {
    type: 'object', additionalProperties: false, required: ['event', 'tracks'],
    properties: {
        event: submission.properties.course,
        tracks: { type: 'array', description: 'Sorted by startsAt, then id.', items: { ...track, required: ['id', 'startsAt', 'gleis'], properties: {
            ...track.properties, gleis: { type: 'integer', enum: [1, 2] },
            badge: { type: 'string', maxLength: 256, description: 'Optional, not sent by the service: the consoles fill it themselves. The text of the tour\'s badge QR code: a CCC hub redeem link, https://events.ccc.de/congress/2026/hub/me/redeem_badge/<token>/.' },
            badgeId: { type: 'string', format: 'uuid', description: 'Optional (only while the service\'s hub badges are on). The CCC hub badge (UUID) of the tour; every date of a tour shares it. An admin\'s choice on /admin, else the assembly\'s badge whose name contains the tour\'s title from the shop. Left out when there is none or the shop or hub cannot be reached.' },
            badgeImage: { type: 'string', format: 'uri', maxLength: 256, description: 'Optional, sent with badgeId when the hub has an image for that badge. An https URL of the badge\'s image (PNG or JPEG, square; the hub\'s are 256 to 512 pixels), shown next to the QR code.' },
        } } },
    },
};
const json = schema => ({ 'application/json': { schema } });
const response = (description, schema) => ({ description, content: json(schema) });
const error = { type: 'object', required: ['error'], properties: { error: { type: 'string' } } };
const storedScore = {
    type: 'object', additionalProperties: false,
    required: ['id', 'scope', 'course', 'name', 'ms', 'platform', 'achievedAt', 'submittedAt'],
    properties: {
        ...submission.properties, id: { type: 'string', pattern: '^[a-f0-9]{32}$' }, platform: score.properties.platform, submittedAt: score.properties.submittedAt,
        scope: { type: 'string', maxLength: 200, description: 'The scope the score was first submitted with; empty for the legacy scope.' },
    },
};

export const openapi = {
    openapi: '3.0.3',
    info: { title: 'Hackertours Racing Highscores API', version: '1.4.0', description: 'Shared public leaderboard for Nintendo 3DS, Xbox 360, Nintendo Switch and Game Boy Advance (through its link server), and the Gleis assignment of tour departures shown on the consoles\' departure boards. Data is kept apart per pretix shop and event (scope). Authenticated console submissions are client-reported, not cheat-proof. The HTML admin page at /admin (Keycloak login; scores, the Gleis overview and the tours\' hub badges) is not part of this API.' },
    servers: [{ url: '/' }],
    components: { securitySchemes: { bearer: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' } }, schemas: { Score: score, Submission: submission, StoredScore: storedScore, TourList: tourList, TrackMap: trackMap } },
    paths: {
        '/healthz': { get: { operationId: 'getHealth', summary: 'Check the service and database', responses: { 200: response('Healthy', { type: 'object', properties: { status: { type: 'string', enum: ['ok'] } } }) } } },
        '/api/courses': { get: { operationId: 'getCourses', summary: 'List courses with scores', parameters: [scopeQuery], responses: { 400: response('Invalid scope', error), 200: response('Course summaries of the scope, sorted by course', { type: 'array', items: { type: 'object', required: ['course', 'count', 'bestMs'], properties: { course: submission.properties.course, count: { type: 'integer', minimum: 1 }, bestMs: score.properties.ms } } }) } } },
        '/api/scores/{course}': { get: {
            operationId: 'getScores', summary: 'Get all scores, fastest first; ties use earlier achievedAt, then id',
            parameters: [
                { name: 'course', in: 'path', required: true, schema: submission.properties.course },
                { name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 9007199254740991 }, description: 'Optional positive integer. Omit to return every score; unknown courses return [].' },
                scopeQuery,
            ],
            responses: { 200: response('Ranked scores of the scope', { type: 'array', items: score }), 400: response('Invalid course, limit or scope', error) },
        } },
        '/api/tracks/{event}': {
            parameters: [{ name: 'event', in: 'path', required: true, schema: { ...submission.properties.course, description: 'Pretix event slug, e.g. 40c3ht.' } }, scopeQuery],
            get: {
                operationId: 'getTracks', summary: 'Get the Gleis (platform track) of every known tour slot of an event',
                responses: { 200: response('Gleis assignments of the scope; unknown events have none', trackMap), 400: response('Invalid event or scope', error) },
            },
            put: {
                operationId: 'claimTracks', summary: 'Report an event\'s tour slots and get their Gleise (shares the per-client quota)', security: [{ bearer: [] }],
                description: 'Same token rules as score submission. Send application/json, at most 16384 bytes. Unseen ids get a Gleis that never changes afterwards: Gleis 1 unless a tour there departs less than 15 minutes before or after it, then Gleis 2 (with both taken: the one with fewer such neighbours, ties to Gleis 1). Known ids keep their Gleis; a changed startsAt is stored. Ids not listed are kept. Every scope has its own map, assigned by the same rule.',
                requestBody: { required: true, content: json(tourList) },
                responses: {
                    200: response('All Gleis assignments of the event', trackMap),
                    400: response('Invalid event or scope, malformed JSON, invalid tours, wrong content type, or oversized body', error),
                    401: response('Missing, invalid or expired access token', error), 403: response('Token client is not allowed', error),
                    429: { ...response('Client quota exhausted', error), headers: { 'Retry-After': { schema: { type: 'integer' }, description: 'Seconds until next minute.' } } },
                },
            },
        },
        '/api/scores': { post: {
            operationId: 'submitScore', summary: 'Submit a score (60 requests per client per minute)', security: [{ bearer: [] }],
            description: 'Keycloak RS256 access token with issuer, exp, iat, sub and allowed azp required. Platform comes from azp, never the body. Send application/json, at most 4096 bytes. Only the five documented fields and the optional scope are accepted. Ids are unique across scopes: a duplicate id returns the existing row unchanged, even if valid submitted fields or the scope differ.',
            requestBody: { required: true, content: json(submission) },
            responses: {
                200: response('Idempotent retry; existing score', storedScore), 201: response('Score created', storedScore),
                400: response('Malformed JSON, invalid fields, wrong content type, or oversized body', error),
                401: response('Missing, invalid or expired access token', error), 403: response('Token client is not allowed', error),
                429: { ...response('Client quota exhausted', error), headers: { 'Retry-After': { schema: { type: 'integer' }, description: 'Seconds until next minute.' } } },
            },
        } },
    },
};
