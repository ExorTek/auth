/**
 * A relying-party login against the hermetic stub OP: one stub server per
 * test file, whose token and UserInfo answers each test sets, and a helper
 * that runs authorize + callback with an id_token bound to the flow.
 */
import { createOAuth, defineProvider } from '../../src/index.js';
import { makeSigner, startStubAS } from '@exortek/shared/test-helpers/oidc-stub';

export const CLIENT_ID = 'client-abc';

/**
 * @returns {Promise<{
 *   as: Awaited<ReturnType<typeof startStubAS>>,
 *   signer: Awaited<ReturnType<typeof makeSigner>>,
 *   answers: { token?: (body: URLSearchParams) => object, userinfo?: () => object, idToken?: string },
 * }>}
 */
export async function startRig() {
  const signer = await makeSigner();
  /** @type {{ token?: (body: URLSearchParams) => object, userinfo?: () => object, idToken?: string }} */
  const answers = {};
  const as = await startStubAS({
    publicJwks: [signer.publicJwk],
    token: body =>
      answers.token ? answers.token(body) : { access_token: 'at-1', token_type: 'Bearer', id_token: answers.idToken },
    userinfo: () => (answers.userinfo ? answers.userinfo() : { sub: 'user-1' }),
  });
  return { as, signer, answers };
}

/**
 * An OIDC provider on the stub, with static endpoints.
 *
 * @param {Awaited<ReturnType<typeof startStubAS>>} as
 * @param {object} [overrides]  ProviderDefinition fields
 */
export function stubProvider(as, overrides = {}) {
  return defineProvider({
    id: 'idp',
    kind: 'oidc',
    authorizationEndpoint: `${as.base}/authorize`,
    tokenEndpoint: `${as.base}/token`,
    userinfoEndpoint: `${as.base}/userinfo`,
    jwksUri: as.jwksUri,
    issuer: as.issuer,
    jwksOptions: { allowInsecure: true },
    ...overrides,
  });
}

/**
 * @param {ReturnType<typeof stubProvider>} provider
 * @param {object} [extra]  further createOAuth config
 */
export function stubHub(provider, extra = {}) {
  return createOAuth({
    baseUrl: 'https://app.test',
    callback: '/auth/{provider}/callback',
    providers: [provider({ clientId: CLIENT_ID, clientSecret: 'secret' })],
    ...extra,
  });
}

/**
 * Run one login on `oauth` for provider `idp`; the OP answers with an
 * id_token carrying `claims` (on top of iss / sub / aud / nonce), unless
 * `claims` is `null` (an OAuth 2.0 provider: no id_token).
 *
 * @param {{ signer: any, as: any, answers: any }} rig
 * @param {ReturnType<typeof createOAuth>} oauth
 * @param {Record<string, unknown> | null} [claims]
 * @param {Record<string, unknown>} [query]  extra callback parameters
 */
export async function login(rig, oauth, claims = {}, query = {}) {
  const { session } = await oauth.authorize('idp');
  const flow = JSON.parse(Buffer.from(session, 'base64url').toString());
  rig.answers.idToken =
    claims === null
      ? undefined
      : await rig.signer.mint(
          { iss: rig.as.issuer, sub: 'user-1', aud: CLIENT_ID, nonce: flow.nonce, ...claims },
          { expiresIn: '5m' },
        );
  return oauth.callback('idp', { code: 'c', state: flow.state, ...query }, { session });
}
