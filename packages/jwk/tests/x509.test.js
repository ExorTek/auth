import { test } from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';

import { importPEM, exportJWK, thumbprint, JwkError, ErrorCode } from '../src/index.js';

// Self-signed certificates generated once with openssl and pinned here.
const EC_CERT = `-----BEGIN CERTIFICATE-----
MIIBajCCARCgAwIBAgIUOWf0uHHdzgptM3QI3baOxum+Us8wCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPZXhvcnRlay10ZXN0LWVjMCAXDTI2MTIyMTE5NTgwN1oYDzIx
MjYxMTI3MTk1ODA3WjAaMRgwFgYDVQQDDA9leG9ydGVrLXRlc3QtZWMwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAAR9p/2m34xLvO2NYD+mICloTFP9QqyOvKDih3KY
bRlXIM8WEwkaswpdNMC9Yfv+NJnq5fQaeHw8pVlAsqNSUTW2ozIwMDAdBgNVHQ4E
FgQUn7LUFuKDBa85UFUrGy8uRiEbhLMwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO
PQQDAgNIADBFAiA5WpNnR+XZFQE3mpmAtuG+0xapOqwly7fyCwevj1tN/AIhAMjc
7/rSU1g0yRhXWOkNdLOIaGLXJHAaB4dDsrFsP+90
-----END CERTIFICATE-----
`;
const RSA_CERT = `-----BEGIN CERTIFICATE-----
MIIC+DCCAeCgAwIBAgIUVajAUMflMGiQRtDl4YB7VNCJg8swDQYJKoZIhvcNAQEL
BQAwGzEZMBcGA1UEAwwQZXhvcnRlay10ZXN0LXJzYTAgFw0yNjEyMjExOTU4MDda
GA8yMTI2MTEyNzE5NTgwN1owGzEZMBcGA1UEAwwQZXhvcnRlay10ZXN0LXJzYTCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL6g1jTGG8G+erqpVkQU24mq
J8q+dGbZPiWMyRrcqhgaNjvLjm7HdTrntRpv2qtJToD/5F06IMcec/w9xNeR14Rq
nw9RnG7XUCa2D1BE5HfQ4z4v58/BqKaUgvhX90VgRFXTGV9+uAaebIiq5oaHnz8E
PLz5Mn1ehWS6Oq+6x5QgJuxIcLn5nQ/0V1gm2FtRMHx1eBhsPZ4ZvMfNNNYEH9ig
NH5BfaTfaRIrlXcJ74F9wDRcQ49b28gSOKxAqNYQJM4NEstlWZ8D4UyZ61146nbO
u7odBZ86BGuIB7tt5090Cw9H+lyWE+NjXveOIySb64yqW4mPuc0nU7Pt8uDSnYMC
AwEAAaMyMDAwHQYDVR0OBBYEFP9nP4Trsn1FxJHGWLFGZ8pAMOYFMA8GA1UdEwEB
/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAHPHscRH5IAFXTyN2U9auawKCGKQ
N1R/E2bBUQz3ZVai1Rrp66+VRD8DEn8AXtxqzV6xagIcVbH8uptOIXY3Sc0gxMTH
k5jxlllmTjc8tEAd+PD/zTsPPavWTTAC99/ISSFi33o3i8ge9B88K5WlvVott0GV
etK3UKAs1aCHqaUNjZUuduIkuC+ZQPcNndVInuCoIvxPkOG7ULsYS8Zcmolcmr0X
bWYIHnElWeBEy5NIkzzfStG5mPeGTHmbXpQAQd5/mqrJZylogRtvAuw4ldVh9koF
Eo8AVZ/SzFHzSWWamLA/bXa+wBOtmyaG3LtJdcsiriqtsLgqeDSjqL+VH2Y=
-----END CERTIFICATE-----
`;

test("importPEM 'x509' returns the certificate's public key (EC)", async () => {
  const key = await importPEM(EC_CERT, 'x509');
  assert.equal(key.type, 'public');
  assert.equal(key.asymmetricKeyType, 'ec');
  assert.equal(key.asymmetricKeyDetails.namedCurve, 'prime256v1');
  assert.ok(key.equals(new X509Certificate(EC_CERT).publicKey));
});

test("importPEM 'x509' returns the certificate's public key (RSA)", async () => {
  const key = await importPEM(RSA_CERT, 'x509');
  assert.equal(key.asymmetricKeyType, 'rsa');
  assert.equal(key.asymmetricKeyDetails.modulusLength, 2048);
});

test("importPEM 'x509' accepts DER bytes", async () => {
  const der = new X509Certificate(EC_CERT).raw;
  const key = await importPEM(der, 'x509');
  assert.ok(key.equals(new X509Certificate(EC_CERT).publicKey));
});

test('a key imported from a certificate exports to a stable JWK and thumbprint', async () => {
  const key = await importPEM(EC_CERT, 'x509');
  const jwk = await exportJWK(key);
  assert.equal(jwk.kty, 'EC');
  assert.equal(jwk.crv, 'P-256');
  assert.equal(jwk.d, undefined);
  assert.equal(await thumbprint(jwk), await thumbprint(await exportJWK(await importPEM(EC_CERT, 'x509'))));
});

test("importPEM 'x509' rejects garbage with INVALID_KEY", async () => {
  await assert.rejects(
    () => importPEM('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n', 'x509'),
    err => err instanceof JwkError && err.code === ErrorCode.INVALID_KEY,
  );
});

test('importPEM rejects an unknown format with INVALID_FORMAT', async () => {
  await assert.rejects(
    () => importPEM(EC_CERT, /** @type {any} */ ('x509-chain')),
    err => err instanceof JwkError && err.code === ErrorCode.INVALID_FORMAT,
  );
});
