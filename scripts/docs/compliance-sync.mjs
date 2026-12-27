#!/usr/bin/env node
// web/content/compliance.mdx is docs/compliance.md with a site header. Keep
// the two from drifting: everything after the site header must equal the
// repository document after its title line.
//
//   node scripts/docs/compliance-sync.mjs          check
//   node scripts/docs/compliance-sync.mjs --write  regenerate the site page

import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = new URL('../../', import.meta.url);
const repoDoc = fileURLToPath(new URL('docs/compliance.md', root));
const sitePage = fileURLToPath(new URL('web/content/compliance.mdx', root));

const HEADER = `---
title: 'Compliance mapping — NIST / OWASP / PCI DSS / FIPS'
description: 'How @exortek/auth packages map onto NIST SP 800-63B-4, OWASP ASVS 5.0, PCI DSS 4.0.1 and FIPS: what is on by default and what you enable.'
sidebarTitle: Compliance
---

import { Callout } from 'nextra/components';

# Compliance mapping

<Callout type="info">
  This page is generated from [\`docs/compliance.md\`](https://github.com/ExorTek/auth/blob/master/docs/compliance.md)
  in the repository (\`node scripts/docs/compliance-sync.mjs --write\`). Edit that file, not this page.
</Callout>
`;

const source = readFileSync(repoDoc, 'utf8');
const title = '# Compliance mapping\n';
if (!source.startsWith(title)) {
  console.error(`docs/compliance.md must start with "${title.trim()}"`);
  process.exit(1);
}
const expected = HEADER + source.slice(title.length);

if (process.argv.includes('--write')) {
  writeFileSync(sitePage, expected);
  console.log('wrote web/content/compliance.mdx');
} else if (readFileSync(sitePage, 'utf8') !== expected) {
  console.error('web/content/compliance.mdx is out of date with docs/compliance.md.');
  console.error('Run: node scripts/docs/compliance-sync.mjs --write');
  process.exit(1);
} else {
  console.log('compliance page matches docs/compliance.md');
}
