// Build the publishable npm package into dist/package/, then publish that directory:
//
//   pnpm build && npm publish dist/package
//
// This package stays private in the repo. Node will not strip types from a file under
// node_modules, so the published package ships one bundled JavaScript file; the bundle
// inlines this package's sources and the HTTP layer it shares with tools/interop (a
// workspace-local `file:` dependency npm cannot resolve), and the generated manifest lists
// only the registry dependencies the bundle still imports.

import { build } from 'esbuild';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const PUBLISHED_NAME = '@ezpds/custos-mcp';

const packageDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(fs.readFileSync(path.join(packageDir, 'package.json'), 'utf8'));
const interopPkg = JSON.parse(
  fs.readFileSync(path.join(packageDir, '..', 'interop', 'package.json'), 'utf8'),
);
const outDir = path.join(packageDir, 'dist', 'package');
const bin = 'custos-mcp.js';

// Registry dependencies: this package's, plus the interop ones its shared code imports.
const registryDeps = Object.fromEntries(
  Object.entries({ ...interopPkg.dependencies, ...pkg.dependencies }).filter(
    ([, spec]) => !String(spec).startsWith('file:'),
  ),
);

fs.rmSync(outDir, { recursive: true, force: true });
const result = await build({
  entryPoints: [path.join(packageDir, 'src', 'launch.ts')],
  outfile: path.join(outDir, bin),
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  external: Object.keys(registryDeps),
  banner: { js: '#!/usr/bin/env node' },
  legalComments: 'none',
  logLevel: 'warning',
  metafile: true,
});
fs.chmodSync(path.join(outDir, bin), 0o755);

// Ship only the dependencies the bundle actually imports.
const imported = new Set(
  Object.values(result.metafile.outputs)
    .flatMap((output) => output.imports)
    .filter((entry) => entry.external)
    .map((entry) => entry.path.split('/').slice(0, entry.path.startsWith('@') ? 2 : 1).join('/')),
);
const dependencies = Object.fromEntries(
  Object.entries(registryDeps)
    .filter(([name]) => imported.has(name))
    .sort(([a], [b]) => a.localeCompare(b)),
);

const manifest = {
  name: PUBLISHED_NAME,
  version: pkg.version,
  description: pkg.description,
  license: pkg.license,
  repository: pkg.repository,
  keywords: pkg.keywords,
  type: 'module',
  engines: pkg.engines,
  bin: { 'custos-mcp': `./${bin}` },
  dependencies,
  publishConfig: { access: 'public' },
};
fs.writeFileSync(path.join(outDir, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`);
fs.copyFileSync(path.join(packageDir, 'README.md'), path.join(outDir, 'README.md'));
fs.copyFileSync(path.join(packageDir, '..', '..', 'LICENSE'), path.join(outDir, 'LICENSE'));
console.log(`built ${path.relative(packageDir, outDir)} (${PUBLISHED_NAME}@${pkg.version})`);
