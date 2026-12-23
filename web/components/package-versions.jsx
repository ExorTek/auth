import { useMDXComponents } from '../mdx-components.jsx';
import { packageVersions } from '../lib/package-versions.js';

const CHANGELOG = 'https://github.com/ExorTek/auth/blob/master/packages';

// Server component: the table of documented versions, built from package.json.
// It renders through the theme's MDX components, so it looks like every
// Markdown table on the site (borders, padding, link and code styles).
export function PackageVersions() {
  const {
    table: Table,
    thead: Thead = 'thead',
    tbody: Tbody = 'tbody',
    tr: Tr,
    th: Th,
    td: Td,
    a: A,
    code: Code,
  } = useMDXComponents();
  return (
    <Table>
      <Thead>
        <Tr>
          <Th>Package</Th>
          <Th>Documented version</Th>
          <Th>Upgrade notes</Th>
          <Th>Changelog</Th>
        </Tr>
      </Thead>
      <Tbody>
        {packageVersions().map(({ name, short, version }) => {
          const major = Number(version.split('.')[0]);
          return (
            <Tr key={name}>
              <Td>
                <A href={`/${short}`}>
                  <Code>{name}</Code>
                </A>
              </Td>
              <Td>
                <Code>{version}</Code>
              </Td>
              <Td>
                <A href={`/${short}/upgrading`}>
                  {major - 1}.x to {major}.0.0
                </A>
              </Td>
              <Td>
                <A href={`${CHANGELOG}/${short}/CHANGELOG.md`}>CHANGELOG</A>
              </Td>
            </Tr>
          );
        })}
      </Tbody>
    </Table>
  );
}
