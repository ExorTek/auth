/**
 * Apple ("Sign in with Apple") — OpenID Connect provider. Apple has no
 * userinfo endpoint: the user is resolved from the verified id_token.
 * Requesting `name` / `email` forces `response_mode=form_post`, so Apple
 * POSTs the callback. The login middleware accepts that POST; calling
 * `callback()` yourself, pass the parsed form body as the query.
 *
 * Apple's client secret is a short-lived ES256 JWT signed with the `.p8`
 * key of your Apple developer account. Pass `teamId`, `keyId` and
 * `privateKey` and the preset mints, caches and renews it; a ready-made
 * `clientSecret` string still works.
 *
 * The user's name is sent once, on the first authorization, in a `user`
 * form field. It surfaces as `user.name` on that callback only, so store it
 * then. It is not signed by Apple: treat it as user input.
 *
 * @example
 * import { apple } from '@exortek/oauth2/providers/apple';
 * apple({ clientId: 'com.example.web', teamId, keyId, privateKey: readFileSync('AuthKey.p8', 'utf8') });
 */
import { createPrivateKey, KeyObject } from 'node:crypto';

import { sign as jwtSign } from '@exortek/jwt';
import { isNonEmptyString, isNullish, isObject } from '@exortek/shared/predicates';

import { invalidArgument, requireNonEmptyString } from '../internal/guards.js';
import { defineProvider } from './_base.js';

const APPLE_ISSUER = 'https://appleid.apple.com';
// Apple allows up to six months; a short life limits what a leaked one is worth.
const SECRET_TTL_SEC = 3600;
const SECRET_REFRESH_SKEW_SEC = 300;
const MAX_USER_FIELD_LENGTH = 4096;

const preset = defineProvider({
  id: 'apple',
  kind: 'oidc',
  authorizationEndpoint: 'https://appleid.apple.com/auth/authorize',
  tokenEndpoint: 'https://appleid.apple.com/auth/token',
  jwksUri: 'https://appleid.apple.com/auth/keys',
  revocationEndpoint: 'https://appleid.apple.com/auth/revoke',
  issuer: APPLE_ISSUER,
  idTokenAlgs: ['RS256'],
  // Apple rejects an explicit `openid` scope; it returns an id_token
  // regardless. Requesting name/email requires the form_post response.
  autoOpenidScope: false,
  defaultScopes: ['name', 'email'],
  authorizationParams: { response_mode: 'form_post' },
  mapUser: (_raw, claims = {}) =>
    /** @type {import('./_base.js').NormalizedUserFields} */ ({
      sub: claims.sub,
      email: claims.email,
      emailVerified: claims.email_verified === true || claims.email_verified === 'true',
    }),
  mapCallbackParams: query => nameFromUserField(query.user),
});

/**
 * @param {import('./_base.js').ProviderAppOptions & {
 *   teamId?: string,
 *   keyId?: string,
 *   privateKey?: string | import('node:crypto').KeyObject,
 * }} options  `teamId`, `keyId` and `privateKey` go together and replace `clientSecret`
 * @returns {import('./_base.js').ResolvedProvider}
 */
export function apple(options) {
  const provider = preset(options);
  const { teamId, keyId, privateKey, clientSecret } = options;
  if (isNullish(teamId) && isNullish(keyId) && isNullish(privateKey)) {
    return provider;
  }
  if (!isNullish(clientSecret)) {
    throw invalidArgument('apple: pass either clientSecret or teamId + keyId + privateKey, not both');
  }
  provider.clientSecretProvider = createClientSecret({
    teamId: requireNonEmptyString(teamId, 'apple.teamId'),
    keyId: requireNonEmptyString(keyId, 'apple.keyId'),
    key: importSigningKey(privateKey),
    clientId: provider.clientId,
  });
  return provider;
}

/**
 * @param {unknown} privateKey
 * @returns {import('node:crypto').KeyObject}
 */
function importSigningKey(privateKey) {
  let key = privateKey;
  if (isNonEmptyString(key)) {
    try {
      key = createPrivateKey(key);
    } catch (cause) {
      throw invalidArgument('apple.privateKey is not a readable PEM private key', { cause });
    }
  }
  if (!(key instanceof KeyObject) || key.type !== 'private' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw invalidArgument('apple.privateKey must be an EC P-256 private key (the .p8 file, as PEM or KeyObject)');
  }
  return key;
}

/**
 * @param {{ teamId: string, keyId: string, key: import('node:crypto').KeyObject, clientId: string }} config
 * @returns {() => Promise<string>}
 */
function createClientSecret({ teamId, keyId, key, clientId }) {
  /** @type {Promise<string> | null} */
  let cached = null;
  let renewAt = 0;
  return () => {
    const now = Date.now();
    if (cached === null || now >= renewAt) {
      renewAt = now + (SECRET_TTL_SEC - SECRET_REFRESH_SKEW_SEC) * 1000;
      const minted = /** @type {Promise<string>} */ (
        jwtSign({}, key, {
          alg: 'ES256',
          kid: keyId,
          issuer: teamId,
          subject: clientId,
          audience: APPLE_ISSUER,
          expiresIn: SECRET_TTL_SEC,
        })
      );
      cached = minted;
      // A failed signing must not stay cached: drop it so the next call retries.
      minted.catch(() => {
        if (cached === minted) {
          cached = null;
        }
      });
    }
    return cached;
  };
}

/**
 * The display name from Apple's first-login `user` field. The field reaches
 * us through the browser and nothing signs it, so only the name is read (the
 * email comes from the id_token) and anything malformed is ignored.
 *
 * @param {unknown} field
 * @returns {{ name?: string }}
 */
function nameFromUserField(field) {
  if (!isNonEmptyString(field) || field.length > MAX_USER_FIELD_LENGTH) {
    return {};
  }
  let parsed;
  try {
    parsed = JSON.parse(field);
  } catch {
    return {};
  }
  const name = isObject(parsed) && isObject(parsed.name) ? parsed.name : {};
  const full = [name.firstName, name.lastName].filter(isNonEmptyString).join(' ');
  return full ? { name: full } : {};
}
