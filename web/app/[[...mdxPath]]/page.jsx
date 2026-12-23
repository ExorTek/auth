import { generateStaticParamsFor, importPage } from 'nextra/pages';
import { useMDXComponents as getMDXComponents } from '../../mdx-components.jsx';

export const generateStaticParams = generateStaticParamsFor('mdxPath');

// Every docs page is generated at build time. Without this, a path that is no
// page is rendered on request, answered 404 and kept in the incremental cache
// with a one-year s-maxage: one entry per distinct URL anyone asks for.
export const dynamicParams = false;

export async function generateMetadata(props) {
  const params = await props.params;
  const { metadata } = await importPage(params.mdxPath);

  // Per-page canonical: each page names its own path. The root layout
  // declares none, so the 404 page does not claim the home page.
  const pathname = Array.isArray(params.mdxPath) && params.mdxPath.length ? `/${params.mdxPath.join('/')}` : '/';

  // Point the page's OG/Twitter card at the /og endpoint, which draws this
  // page's own title and description, so every share card is specific.
  const ogUrl = `/og?path=${encodeURIComponent(pathname)}`;

  return {
    ...metadata,
    // The home page title already carries the brand; skip the layout's
    // "%s — @exortek/auth" template there.
    ...(pathname === '/' && typeof metadata?.title === 'string' && { title: { absolute: metadata.title } }),
    alternates: { ...metadata?.alternates, canonical: pathname },
    // Re-declare the stable OG fields: setting openGraph here replaces the
    // layout's object wholesale, so siteName/type/locale would be lost.
    openGraph: {
      type: 'website',
      siteName: '@exortek/auth',
      locale: 'en_US',
      ...metadata?.openGraph,
      url: pathname,
      images: [{ url: ogUrl, width: 1200, height: 630 }],
    },
    twitter: { card: 'summary_large_image', ...metadata?.twitter, images: [ogUrl] },
  };
}

const Wrapper = getMDXComponents().wrapper;

export default async function Page(props) {
  const params = await props.params;
  const result = await importPage(params.mdxPath);
  const { default: MDXContent, toc, metadata, sourceCode } = result;
  return (
    <Wrapper toc={toc} metadata={metadata} sourceCode={sourceCode}>
      <MDXContent {...props} params={params} />
    </Wrapper>
  );
}
