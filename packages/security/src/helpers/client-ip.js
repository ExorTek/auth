import { BlockList, isIP } from 'node:net';

import { unmapIpv4 } from '@exortek/shared/ip';
import { isArray, isInteger, isString } from '@exortek/shared/predicates';

import { invalidArgument } from '../internal/guards.js';

/**
 * Extract the real client IP from a request-like object, honouring a
 * trust-proxy policy. Node behind a load balancer sees the LB's IP in
 * `req.socket.remoteAddress`; the real client sits inside
 * `X-Forwarded-For` — but only reachable safely by walking the chain
 * **right-to-left** past the trusted proxy hops, because a client can
 * forge left-most entries and every conforming proxy *appends* the
 * address it saw.
 *
 * The walk runs over `[socket.remoteAddress, ...X-Forwarded-For reversed]`
 * — the same address list Express's `trust proxy` uses — with every
 * repeated header value included and IPv4-mapped IPv6 (`::ffff:1.2.3.4`)
 * folded to plain IPv4 before comparison.
 *
 * ### `trustProxy` semantics
 *
 * | Value              | Meaning                                                                                     |
 * | ------------------ | ------------------------------------------------------------------------------------------- |
 * | `false` (default)  | Ignore forwarding headers; return `socket.remoteAddress`. Only correct when Node is edge-facing. |
 * | `true`             | Trust every hop. Returns the left-most entry — **spoofable unless the first proxy strips inbound XFF**. Emits a one-time process warning (`EXORTEK_SECURITY_TRUST_PROXY_TRUE`). |
 * | `string[]`         | Skip addresses in the list (starting with the socket peer); return the first untrusted one. |
 *
 * A `trustProxy` list holds IP addresses, CIDR ranges (`10.0.0.0/8`,
 * `fd00::/8`) and the names Express accepts for its `trust proxy` setting:
 * `loopback`, `linklocal`, `uniquelocal`. IPv6 is compared as an address,
 * not as text. Any other entry throws `INVALID_ARGUMENT`.
 *
 * ### `proxyCount`
 *
 * Same meaning as Express `trust proxy: N`: the N hops closest to Node —
 * counting the socket peer as the first — are trusted, and the client is
 * the next address out. `0` trusts nothing (the socket peer). When the
 * chain is shorter than N the furthest address is returned. Use it when
 * the chain depth is known but the addresses aren't stable (e.g. Cloudflare
 * + a k8s ingress). Wins over `trustProxy` when both are set.
 *
 * Only `X-Forwarded-For` is read by default; `X-Real-IP` and similar
 * single-value headers are spoofable unless your proxy overwrites them, so
 * they are used only when named in `headers`.
 *
 * @param {{
 *   headers?: Record<string, string | string[] | undefined>,
 *   socket?: { remoteAddress?: string },
 *   ip?: string,
 * }} req
 * @param {{
 *   trustProxy?: boolean | string[],
 *   proxyCount?: number,
 *   headers?: string[],
 * }} [options]
 * @returns {string | undefined}
 */
export function getClientIp(req, options = {}) {
  const trustProxy = options.trustProxy ?? false;
  const proxyCount = options.proxyCount;
  if (proxyCount !== undefined && (!isInteger(proxyCount) || proxyCount < 0)) {
    throw invalidArgument('getClientIp.options.proxyCount must be a non-negative integer');
  }
  if (proxyCount === undefined && trustProxy === true) {
    warnTrustProxyAll();
  }
  const headerNames = options.headers ?? ['x-forwarded-for'];

  const remote = normalizeIp(req.socket?.remoteAddress || req.ip);
  if (trustProxy === false && proxyCount === undefined) {
    return remote;
  }

  // Closest first: the socket peer, then each forwarded hop right-to-left.
  const forwarded = readForwarded(req.headers, headerNames);
  const addrs = remote === undefined ? forwarded.reverse() : [remote, ...forwarded.reverse()];
  if (addrs.length === 0) {
    return undefined;
  }

  if (proxyCount !== undefined) {
    // Without a socket peer the first forwarded entry stands in for hop 0.
    const index = remote === undefined ? proxyCount - 1 : proxyCount;
    if (index < 0) {
      return undefined;
    }
    return addrs[Math.min(index, addrs.length - 1)];
  }
  if (isArray(trustProxy)) {
    const trusted = trustedList(trustProxy);
    for (const addr of addrs) {
      if (!isTrusted(trusted, addr)) {
        return addr;
      }
    }
    return addrs[addrs.length - 1]; // every hop trusted — the furthest one
  }
  // trustProxy === true → every hop is trusted; the client sits furthest out.
  // This is spoofable unless the first proxy strips inbound XFF.
  return addrs[addrs.length - 1];
}

let warnedTrustProxyAll = false;

function warnTrustProxyAll() {
  if (warnedTrustProxyAll) {
    return;
  }
  warnedTrustProxyAll = true;
  process.emitWarning(
    'getClientIp: trustProxy: true trusts every X-Forwarded-For hop, which lets any client spoof its IP unless your first proxy overwrites the header. Pass an explicit IP/CIDR list in trustProxy (string[]) or a hop count in proxyCount instead.',
    { code: 'EXORTEK_SECURITY_TRUST_PROXY_TRUE' },
  );
}

/**
 * Every address in the named forwarding headers, left-to-right, across
 * repeated header lines.
 *
 * @param {Record<string, string | string[] | undefined> | undefined} headers
 * @param {string[]} names
 * @returns {string[]}
 */
function readForwarded(headers, names) {
  for (const name of names) {
    const raw = headers?.[name];
    const lines = isArray(raw) ? raw : [raw];
    const parts = [];
    for (const line of lines) {
      if (!isString(line)) {
        continue;
      }
      for (const part of line.split(',')) {
        const addr = normalizeIp(part.trim());
        if (addr) {
          parts.push(addr);
        }
      }
    }
    if (parts.length > 0) {
      return parts;
    }
  }
  return [];
}

/**
 * @param {string | undefined} addr
 * @returns {string | undefined}
 */
function normalizeIp(addr) {
  if (!isString(addr) || addr.length === 0) {
    return undefined;
  }
  return unmapIpv4(addr);
}

// The ranges behind the names Express's `trust proxy` setting accepts.
/** @type {Record<string, string[]>} */
const NAMED_RANGES = {
  loopback: ['127.0.0.0/8', '::1/128'],
  linklocal: ['169.254.0.0/16', 'fe80::/10'],
  uniquelocal: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'],
};

/** @param {number} family */
const familyName = family => (family === 6 ? 'ipv6' : 'ipv4');

// Built once per list. The list is keyed by identity and checked against
// its contents, so a list changed after first use is rebuilt.
/** @type {WeakMap<unknown[], { signature: string, list: BlockList }>} */
const compiledLists = new WeakMap();

/**
 * @param {unknown[]} entries
 * @returns {BlockList}
 */
function trustedList(entries) {
  const signature = entries.join('\n');
  const cached = compiledLists.get(entries);
  if (cached && cached.signature === signature) {
    return cached.list;
  }
  const list = new BlockList();
  for (const entry of entries) {
    addTrusted(list, entry);
  }
  compiledLists.set(entries, { signature, list });
  return list;
}

/**
 * @param {BlockList} list
 * @param {unknown} entry
 */
function addTrusted(list, entry) {
  const fail = () =>
    invalidArgument(
      `getClientIp.options.trustProxy entries must be an IP address, a CIDR range or loopback / linklocal / uniquelocal; got ${JSON.stringify(entry) ?? String(entry)}`,
    );
  if (!isString(entry)) {
    throw fail();
  }
  const named = NAMED_RANGES[entry.toLowerCase()];
  if (named) {
    for (const range of named) {
      addTrusted(list, range);
    }
    return;
  }
  const slash = entry.indexOf('/');
  const addr = unmapIpv4(slash === -1 ? entry : entry.slice(0, slash));
  const family = isIP(addr);
  if (family === 0) {
    throw fail();
  }
  if (slash === -1) {
    list.addAddress(addr, familyName(family));
    return;
  }
  const prefix = entry.slice(slash + 1);
  const bits = Number(prefix);
  if (!/^\d{1,3}$/.test(prefix) || bits > (family === 6 ? 128 : 32)) {
    throw fail();
  }
  list.addSubnet(addr, bits, familyName(family));
}

/**
 * @param {BlockList} list
 * @param {string} addr
 */
function isTrusted(list, addr) {
  const family = isIP(addr);
  return family !== 0 && list.check(addr, familyName(family));
}
