import { test } from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate, createPrivateKey } from 'node:crypto';

import { sign, verify, JwtError, ErrorCode } from '../src/index.js';

// Self-signed P-256 certificate and its PKCS#8 key, generated once with openssl and pinned here.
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
const EC_PKCS8 = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg1fPS5ZUz5ObyBlWa
Uph5Rqt4yes6hObMAvNL/2wx9GyhRANCAAR9p/2m34xLvO2NYD+mICloTFP9QqyO
vKDih3KYbRlXIM8WEwkaswpdNMC9Yfv+NJnq5fQaeHw8pVlAsqNSUTW2
-----END PRIVATE KEY-----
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
const RSA_PKCS8 = `-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC+oNY0xhvBvnq6
qVZEFNuJqifKvnRm2T4ljMka3KoYGjY7y45ux3U657Uab9qrSU6A/+RdOiDHHnP8
PcTXkdeEap8PUZxu11Amtg9QROR30OM+L+fPwaimlIL4V/dFYERV0xlffrgGnmyI
quaGh58/BDy8+TJ9XoVkujqvuseUICbsSHC5+Z0P9FdYJthbUTB8dXgYbD2eGbzH
zTTWBB/YoDR+QX2k32kSK5V3Ce+BfcA0XEOPW9vIEjisQKjWECTODRLLZVmfA+FM
metdeOp2zru6HQWfOgRriAe7bedPdAsPR/pclhPjY173jiMkm+uMqluJj7nNJ1Oz
7fLg0p2DAgMBAAECggEAJQNrtCGHQC4w/E9m7Z8zJV7BjS8/wLyLwZS9c5bG/BkS
0Ldsd3wI+iAFXRW82qdIM+n7uFJSDPePw7lmoAi0VQSyz7Gj8y2hZXLSNF68Ebug
c/GvS/qpOXb6myfRXkob2qI7efxL1RUrs7mjOxnYRM8Y0AR+1jLlKbKzNG3K1Kq3
LXmRBZmd0o1whCL0+w68tSutqUZwkR9MvSW3wrv/sBL5iADd8Dx94NmED/pJPKET
Qm4zmA66ZQv8EWi4MgoVX1Rr+OrIx009yLesUGDB8U3/lvItwCFFQVHJjCym5NLo
f3xwJ4BZKyfkiuNhbUXgOhgM0K8j/4uGPBIJCZ4e2QKBgQD3aJKOIUNM9W2N5naD
VQHKFbgglojXMulGa3RkK0DB4M5Z1/g69X6Zim1fav95EKb5raK/+vGvJ7nHbpgH
oyVackIPnfea5LSUolh+YiljaVR1+S77WzKc4JCEqBhcTkQbirrF1QlG24u5wBAg
3askZZNHAoLLyjdW0LFu4foDtQKBgQDFP370DjU1PiuNCeQiIEm7QqkWJTQD/aFJ
RH+A7kiZajd/YAvxPu5B1Uoc1FPUB+XYlPqdbQ7FCz6HOMY7JU/Vk3acoTtqjYbn
T+B6Hhz3AeQTE+u2aICREwsW4eFhiDjxI69u1RL+aO4VN6ebOF59pH/bHdCVHezV
cdOUHezPVwKBgCMtJRk8NXttscPpLpSBs51t9R39CTu/q1ct1ACh/bUTJ4Oyp0KK
wRNHkUFtzyEBcxwwyeEN5usGdO2cFdWQJrFzaV0bEqddOSeg5YAiqMvPoAieA0YN
s2aGr0WNONl270wTL3cNUSJX+MfSPPjPS5QDNSt1ee9Lsw6O4Ytoacm5AoGBAKPc
d+7vzqwIlc15Jhhjkl0Kp8VJ6shV76MaUIIfchhg8PHULJehm/T857DDg1Blr0AZ
o4kcjGSNTsivFZ8VBBl9g8/i8aU3JZcL+IP6eD2LSJnAttS2Q/hBRbkgtUd9DzDk
YF1GjZzkNsVRkt+UGItwGPdC8YCvd4xqH0axBYXJAoGAU/FGfnna08JTGNdCm+G/
UKXP/1W+WPvbmfeZr1J61PnIntIKtqjUc2BNhgsqI3O64elm3ApqzBUVeQG0kIIB
gcGIFQIuFRfE/scYEgqePsIaFeg4hVBwnA19XOzgVqtLIBUd6+1S5euXP4Q6bx+3
HSHhwK5NEq/ovJToxiOTvfc=
-----END PRIVATE KEY-----
`;

test('verify accepts an X.509 certificate PEM as the verification key', async () => {
  const token = await sign({ sub: 'u1' }, EC_PKCS8, { alg: 'ES256', expiresIn: '5m' });
  const { payload } = await verify(token, EC_CERT, { alg: ['ES256'] });
  assert.equal(payload.sub, 'u1');
});

test('verify accepts an RSA certificate for RS256 and PS256', async () => {
  for (const alg of ['RS256', 'PS256']) {
    const token = await sign({ sub: 'u2' }, RSA_PKCS8, { alg, expiresIn: '5m' });
    const { payload } = await verify(token, RSA_CERT, { alg: [alg] });
    assert.equal(payload.sub, 'u2');
  }
});

test('verify with a KeyObject taken from the certificate matches the PEM path', async () => {
  const token = await sign({ sub: 'u3' }, EC_PKCS8, { alg: 'ES256', expiresIn: '5m' });
  const key = new X509Certificate(EC_CERT).publicKey;
  const { payload } = await verify(token, key, { alg: ['ES256'] });
  assert.equal(payload.sub, 'u3');
});

test('sign refuses a certificate: it carries no private key', async () => {
  await assert.rejects(
    () => sign({ a: 1 }, EC_CERT, { alg: 'ES256', expiresIn: '5m' }),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_KEY,
  );
});

test('a certificate for the wrong key family is rejected', async () => {
  const token = await sign({ a: 1 }, RSA_PKCS8, { alg: 'RS256', expiresIn: '5m' });
  await assert.rejects(
    () => verify(token, EC_CERT, { alg: ['RS256'] }),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_KEY,
  );
});

test('an HMAC alg never accepts a certificate (RS256 -> HS256 confusion)', async () => {
  const token = await sign({ a: 1 }, 'x'.repeat(32), { alg: 'HS256', expiresIn: '5m' });
  await assert.rejects(
    () => verify(token, RSA_CERT, { alg: ['HS256'] }),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_KEY,
  );
});

test('a certificate signature from another key fails verification', async () => {
  const other = createPrivateKey(RSA_PKCS8);
  const token = await sign({ a: 1 }, other, { alg: 'RS256', expiresIn: '5m' });
  await assert.rejects(() => verify(token, EC_CERT, { alg: ['ES256'] }), JwtError);
});
