import Script from 'next/script';
import { Footer, Layout, Navbar } from 'nextra-theme-docs';
import { Banner, Head } from 'nextra/components';
import { getPageMap } from 'nextra/page-map';
import 'nextra-theme-docs/style.css';
import { versionsKey } from '../lib/package-versions.js';
import './home.css';

const SITE_URL = 'https://auth.memet.dev';
const DESCRIPTION =
  'Framework-agnostic authentication primitives for Node.js 22+, with no runtime dependencies outside @exortek/* — password hashing, OTP, sessions, passkeys, API keys, and the full RFC-compliant JOSE stack (JWK/JWS/JWT/JWE/JWKS). Built on node:crypto.';

export const metadata = {
  metadataBase: new URL(SITE_URL),
  title: {
    default: '@exortek/auth — authentication toolkit for Node.js',
    template: '%s — @exortek/auth',
  },
  description: DESCRIPTION,
  applicationName: '@exortek/auth',
  keywords: [
    'authentication',
    'node.js',
    'jwt',
    'jwe',
    'jws',
    'jwk',
    'jwks',
    'jose',
    'passkey',
    'webauthn',
    'fido2',
    'otp',
    'totp',
    'password hashing',
    'argon2',
    'session',
    'csrf',
    'api keys',
    'magic link',
    'node:crypto',
    'no third-party dependencies',
  ],
  authors: [{ name: 'ExorTek', url: 'https://github.com/ExorTek' }],
  openGraph: {
    type: 'website',
    siteName: '@exortek/auth',
    title: '@exortek/auth — authentication toolkit for Node.js',
    description: DESCRIPTION,
    url: SITE_URL,
    locale: 'en_US',
  },
  twitter: {
    card: 'summary_large_image',
    title: '@exortek/auth — authentication toolkit for Node.js',
    description: DESCRIPTION,
  },
  robots: {
    index: true,
    follow: true,
    googleBot: { index: true, follow: true, 'max-image-preview': 'large', 'max-snippet': -1 },
  },
};

const logo = (
  <span style={{ fontWeight: 700, letterSpacing: '-0.01em' }}>
    @exortek/<span style={{ color: '#12b76a' }}>auth</span>
  </span>
);

// Names the versions the site documents. The storage key follows the versions,
// so a reader who dismissed it sees it again after the next release.
const banner = (
  <Banner storageKey={`versions-${versionsKey()}`}>
    These docs describe the current major of every package. On an older version? See <a href="/versions">versions</a>{' '}
    and the package's upgrade notes.
  </Banner>
);

const navbar = <Navbar logo={logo} projectLink="https://github.com/ExorTek/auth" />;

const footer = (
  <Footer>
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', width: '100%' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1.25rem', fontSize: '0.875rem' }}>
        <a href="/guides">Guides</a>
        <a href="/compliance">Compliance</a>
        <a href="https://github.com/ExorTek/auth">GitHub</a>
        <a href="https://www.npmjs.com/org/exortek">npm</a>
        <a href="https://github.com/ExorTek/auth/blob/master/CONTRIBUTING.md">Contributing</a>
      </div>
      <div style={{ opacity: 0.7 }}>MIT © {new Date().getFullYear()} · @exortek/auth — built on node:crypto</div>
      <div style={{ opacity: 0.55, fontSize: '0.8125rem' }}>
        Privacy-friendly, cookieless analytics (Cloudflare) — no personal data, no tracking cookies.
      </div>
    </div>
  </Footer>
);

export default async function RootLayout({ children }) {
  return (
    <html lang="en" dir="ltr" suppressHydrationWarning>
      <Head color={{ hue: 152, saturation: 58 }} />
      <body>
        <Layout
          banner={banner}
          navbar={navbar}
          footer={footer}
          pageMap={await getPageMap()}
          docsRepositoryBase="https://github.com/ExorTek/auth/tree/master/web"
          sidebar={{ defaultMenuCollapseLevel: 1 }}
          // The theme's default opens a blank issue with a "feedback" label;
          // blank issues are disabled and that label does not exist.
          feedback={{
            content: 'Question? Give us feedback',
            labels: 'type:docs,status:needs-triage',
            link: 'https://github.com/ExorTek/auth/issues/new?template=documentation.yml',
          }}
        >
          {children}
        </Layout>
        {/* Cloudflare Web Analytics — cookieless, privacy-first page metrics. */}
        <Script
          src="https://static.cloudflareinsights.com/beacon.min.js"
          strategy="afterInteractive"
          data-cf-beacon='{"token": "ecd22aa7135345d78a264582b6faba5a"}'
        />
      </body>
    </html>
  );
}
