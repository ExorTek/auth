import { packageVersions } from '../lib/package-versions.js';

const CHANGELOG = 'https://github.com/ExorTek/auth/blob/master/packages';

// Server component: the table of documented versions, built from package.json.
export function PackageVersions() {
  return (
    <table>
      <thead>
        <tr>
          <th>Package</th>
          <th>Documented version</th>
          <th>Upgrade notes</th>
          <th>Changelog</th>
        </tr>
      </thead>
      <tbody>
        {packageVersions().map(({ name, short, version }) => (
          <tr key={name}>
            <td>
              <a href={`/${short}`}>
                <code>{name}</code>
              </a>
            </td>
            <td>
              <code>{version}</code>
            </td>
            <td>
              <a href={`/${short}/upgrading`}>from {Number(version.split('.')[0]) - 1}.x</a>
            </td>
            <td>
              <a href={`${CHANGELOG}/${short}/CHANGELOG.md`}>CHANGELOG</a>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
