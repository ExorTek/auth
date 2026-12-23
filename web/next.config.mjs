import nextra from 'nextra';

const withNextra = nextra({
  defaultShowCopyCode: true,
  search: {
    codeblocks: false,
  },
  mdxOptions: {
    rehypePrettyCodeOptions: {
      theme: {
        light: 'one-light',
        dark: 'one-dark-pro',
      },
    },
  },
});

// Netlify hosts the site (netlify.toml) behind a Cloudflare proxy. The headers
// are set here so they do not depend on a CDN setting outside the repository.
//
// The enforced CSP carries only directives that cannot break Next's inline
// hydration scripts, pagefind or the analytics beacon: no framing, no <base>
// hijack, no plugins, forms post only to this origin. The full source
// allowlist is sent as Report-Only until a deploy shows it breaks nothing
// (search, theme switch, copy buttons); then move it to the enforced header.
const ENFORCED_CSP = "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'";
const REPORTED_CSP = [
  "default-src 'self'",
  // Next inlines its hydration scripts; pagefind compiles WebAssembly.
  "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://static.cloudflareinsights.com",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https://img.shields.io",
  "font-src 'self' data:",
  "connect-src 'self' https://cloudflareinsights.com",
  ENFORCED_CSP,
].join('; ');

const SECURITY_HEADERS = [
  { key: 'Content-Security-Policy', value: ENFORCED_CSP },
  { key: 'Content-Security-Policy-Report-Only', value: REPORTED_CSP },
  { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=(), payment=()' },
];

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  async headers() {
    return [{ source: '/:path*', headers: SECURITY_HEADERS }];
  },
};

export default withNextra(nextConfig);
