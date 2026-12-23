import { ImageResponse } from 'next/og';
import { getPageMap } from 'nextra/page-map';

// Open Graph image endpoint. Pages point their openGraph/twitter image at
// /og?path=<route> (see [[...mdxPath]]/page.jsx generateMetadata); the title
// and description drawn come from that page's own front matter, so nobody can
// put their own text under the project's logo. Anything that is not a docs
// route answers 404. A route handler is used rather than a file-based
// opengraph-image because the optional catch-all segment cannot carry a static
// metadata child (the catch-all must be the last segment).
export const contentType = 'image/png';

const SIZE = { width: 1200, height: 630 };
const BG = '#17181c';
const CREAM = '#e4dcc7';
const GREEN = '#12b76a';
const MUTED = '#8a8f99';

/** Front matter of the docs page at `route`, or undefined when there is none. */
async function frontMatterOf(route) {
  const stack = [...(await getPageMap())];
  while (stack.length) {
    const item = stack.pop();
    if ('children' in item) stack.push(...item.children);
    else if (item.route === route && 'frontMatter' in item) return item.frontMatter ?? {};
  }
  return undefined;
}

export async function GET(request) {
  const route = new URL(request.url).searchParams.get('path');
  const frontMatter = route ? await frontMatterOf(route) : undefined;
  if (!frontMatter) return new Response('Not Found', { status: 404 });

  const title = typeof frontMatter.title === 'string' ? frontMatter.title : '@exortek/auth';
  const heading = title
    .replace(/\s+[—-]\s+Overview$/i, '')
    .trim()
    .slice(0, 80);
  const rawSub =
    typeof frontMatter.description === 'string' ? frontMatter.description : 'Authentication toolkit for Node.js';
  const sub = rawSub.length > 150 ? `${rawSub.slice(0, 147)}…` : rawSub;

  return new ImageResponse(
    <div
      style={{
        height: '100%',
        width: '100%',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        background: BG,
        padding: '72px 80px',
        fontFamily: 'sans-serif',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', fontSize: 34, fontWeight: 700 }}>
        <span style={{ color: CREAM }}>@exortek/</span>
        <span style={{ color: GREEN }}>auth</span>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column' }}>
        <div
          style={{
            display: 'flex',
            fontSize: 68,
            fontWeight: 800,
            color: CREAM,
            lineHeight: 1.1,
            letterSpacing: '-0.02em',
          }}
        >
          {heading}
        </div>
        <div
          style={{
            display: 'flex',
            marginTop: 28,
            fontSize: 30,
            color: MUTED,
            lineHeight: 1.35,
            maxWidth: 960,
          }}
        >
          {sub}
        </div>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', fontSize: 26, color: MUTED }}>
        <span style={{ color: GREEN, marginRight: 14 }}>●</span>
        built on node:crypto · Node.js 22+ · no third-party deps
      </div>
    </div>,
    {
      ...SIZE,
      // The image of a route changes only with a deploy, which changes the
      // page that links it (and Netlify's CDN purges on deploy).
      headers: { 'Cache-Control': 'public, max-age=86400, s-maxage=31536000, immutable' },
    },
  );
}
