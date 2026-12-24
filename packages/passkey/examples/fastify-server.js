// Passkey server demo (Fastify) — register + authenticate over HTTP.
//
//   node packages/passkey/examples/fastify-server.js
//
// Then open http://localhost:3000/ in a browser (use `localhost`, not
// 127.0.0.1 — the RP ID is "localhost" and WebAuthn matches the origin
// exactly) and click "Register a passkey", then "Sign in". The served
// page (examples/dev-page.html) is a self-contained vanilla-JS client;
// no CDN or @simplewebauthn/browser needed.
//
// `@exortek/passkey` ships no framework plugin: it is a pure server-side
// verification library, so this example wires the same
// `registration` / `authentication` calls straight into Fastify routes,
// mirroring the Express demo next to it.
//
// Requires: `yarn workspace @exortek/passkey add fastify` in dev, and `yarn build`
// once so `@exortek/passkey` resolves to its dist.

import Fastify from 'fastify';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { memoryStore } from '@exortek/challenge/stores';
import {
  registration,
  authentication,
  serializeCredential,
  deserializeCredential,
  PasskeyError,
} from '@exortek/passkey';

const DEV_PAGE = readFileSync(new URL('./dev-page.html', import.meta.url));

const RP = { id: 'localhost', name: 'Passkey Demo' };
const ORIGIN = 'http://localhost:3000';
const CHALLENGE_SECRET = 'demo-secret-do-not-use-in-production-please';

// Any @exortek/challenge store works: memoryStore() for one process,
// redisStore(client) behind a load balancer.
const challengeStore = memoryStore();

// In-memory credential table keyed by credential id (base64url). Each row is
// the JSON-safe record from serializeCredential, as a database would keep it.
const credentials = new Map();
// Fake session store keyed by session id (returned as cookie).
const sessions = new Map();

const app = Fastify({ logger: false });

function getOrCreateSession(req, reply) {
  const sid = req.headers.cookie?.match(/sid=([^;]+)/)?.[1];
  if (sid && sessions.has(sid)) return sessions.get(sid);
  const fresh = { id: randomUUID(), userId: 'demo-user' };
  sessions.set(fresh.id, fresh);
  reply.header('Set-Cookie', `sid=${fresh.id}; Path=/; HttpOnly`);
  return fresh;
}

app.get('/', async (req, reply) => reply.type('text/html').send(DEV_PAGE));

app.post('/passkey/register/begin', async (req, reply) => {
  const session = getOrCreateSession(req, reply);
  const { options, challengeToken } = await registration.begin({
    rp: RP,
    user: { id: session.userId, name: 'demo@example.com', displayName: 'Demo User' },
    challengeSecret: CHALLENGE_SECRET,
    challengeStore,
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
  });
  session.challengeToken = challengeToken;
  return options;
});

app.post('/passkey/register/finish', async (req, reply) => {
  const session = getOrCreateSession(req, reply);
  const result = await registration.finish({
    response: req.body,
    challengeToken: session.challengeToken,
    expectedRpId: RP.id,
    expectedOrigin: ORIGIN,
    challengeSecret: CHALLENGE_SECRET,
    challengeStore,
    expectedUserId: session.userId,
  });
  credentials.set(result.credential.id, serializeCredential(result, { userId: session.userId }));
  delete session.challengeToken;
  return { ok: true, credentialId: result.credential.id, aaguid: result.aaguid };
});

app.post('/passkey/login/begin', async (req, reply) => {
  const session = getOrCreateSession(req, reply);
  const { options, challengeToken } = await authentication.begin({
    rpId: RP.id,
    challengeSecret: CHALLENGE_SECRET,
    challengeStore,
    userVerification: 'required',
    allowCredentials: [...credentials.entries()].map(([id, row]) => ({ id, transports: row.transports })),
  });
  session.challengeToken = challengeToken;
  return options;
});

app.post('/passkey/login/finish', async (req, reply) => {
  const session = getOrCreateSession(req, reply);
  const row = credentials.get(req.body.id);
  if (!row) {
    reply.code(404);
    return { error: 'unknown credential' };
  }
  const result = await authentication.finish({
    response: req.body,
    challengeToken: session.challengeToken,
    expectedRpId: RP.id,
    expectedOrigin: ORIGIN,
    challengeSecret: CHALLENGE_SECRET,
    challengeStore,
    // The stored row turned back into the `credential` argument: it carries
    // the id the assertion must match, the owner and the key.
    credential: deserializeCredential(row),
  });
  row.counter = result.newCounter;
  row.backedUp = result.backedUp;
  delete session.challengeToken;
  return { ok: true, verified: true, userId: row.userId };
});

app.setErrorHandler((err, req, reply) => {
  if (err instanceof PasskeyError) {
    return reply.code(err.status).send({ error: err.code, message: err.message });
  }
  reply.code(500).send({ error: 'INTERNAL', message: err.message });
});

export { app };

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT ?? 3000);
  await app.listen({ port, host: '127.0.0.1' });
  // Print the localhost URL (NOT 127.0.0.1): the RP ID is "localhost" and
  // WebAuthn rejects the IP form with "This is an invalid domain".
  console.log(`passkey demo on http://localhost:${port}`);
}
