/**
 * Conditional create (an automatic passkey upgrade) produces a credential
 * without a user gesture, so UP may be 0 (WebAuthn L3 §7.1). That is only
 * accepted for a challenge issued as conditional, so a client cannot opt out
 * of user presence on a regular registration.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin, finish } from '../../src/registration/index.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { makeNoneResponse } from '../_helpers/webauthnFixture.js';
import { memoryIncrStore } from '../_helpers/challengeStore.js';
import { RP_ID, ORIGIN, SECRET } from '../_helpers/ceremony.js';

const isCode = code => err => err instanceof PasskeyError && err.code === code;
const AT = 0x40;
const UP_UV_AT = 0x45;

async function ceremony({ beginConditional, finishConditional, flags, extra = {} }) {
  const store = memoryIncrStore();
  const started = await begin({
    rp: { id: RP_ID, name: 'Example' },
    user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
    challengeSecret: SECRET,
    challengeStore: store,
    ...(beginConditional === undefined ? {} : { conditional: beginConditional }),
  });
  const fixture = makeNoneResponse({
    rpId: RP_ID,
    challengeBase64Url: started.options.challenge,
    origin: ORIGIN,
    flags,
  });
  const run = () =>
    finish({
      response: fixture.response,
      challengeToken: started.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      ...(finishConditional === undefined ? {} : { conditional: finishConditional }),
      ...extra,
    });
  return { started, run };
}

describe('registration.begin({ conditional: true })', () => {
  test('returns mediation beside the options', async () => {
    const { started } = await ceremony({ beginConditional: true, flags: AT });
    assert.equal(started.mediation, 'conditional');
    assert.equal(started.options.mediation, undefined);
  });

  test('a regular begin has no mediation', async () => {
    const { started } = await ceremony({ flags: AT });
    assert.equal(started.mediation, undefined);
  });

  test('conditional must be a boolean', async () => {
    await assert.rejects(() => ceremony({ beginConditional: 'yes', flags: AT }), isCode(ErrorCode.INVALID_ARGUMENT));
  });
});

describe('registration.finish({ conditional: true })', () => {
  test('UP=0 and UV=0 accepted for a conditional challenge', async () => {
    const { run } = await ceremony({ beginConditional: true, finishConditional: true, flags: AT });
    const res = await run();
    assert.equal(res.userPresent, false);
    assert.equal(res.userVerified, false);
  });

  test('requireUserVerification: true still applies when asked for', async () => {
    const { run } = await ceremony({
      beginConditional: true,
      finishConditional: true,
      flags: AT,
      extra: { requireUserVerification: true },
    });
    await assert.rejects(run, isCode(ErrorCode.USER_VERIFICATION_REQUIRED));
  });

  test('UP=0 on a regular challenge → USER_PRESENCE_REQUIRED', async () => {
    const { run } = await ceremony({ flags: AT });
    await assert.rejects(run, isCode(ErrorCode.USER_PRESENCE_REQUIRED));
  });

  test('a regular challenge cannot be finished as conditional', async () => {
    const { run } = await ceremony({ finishConditional: true, flags: AT });
    await assert.rejects(run, isCode(ErrorCode.CHALLENGE_INVALID));
  });

  test('a conditional challenge cannot be finished as a regular one', async () => {
    const { run } = await ceremony({ beginConditional: true, flags: UP_UV_AT });
    await assert.rejects(run, isCode(ErrorCode.CHALLENGE_INVALID));
  });

  test('conditional must be a boolean', async () => {
    const { run } = await ceremony({ beginConditional: true, finishConditional: 1, flags: AT });
    await assert.rejects(run, isCode(ErrorCode.INVALID_ARGUMENT));
  });
});
