// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const root = fileURLToPath(new URL('../../', import.meta.url));
const targetDir = join(root, 'target');
const target = 'wasm32v1-none';
const profile = 'min-size-release';
const output = join(targetDir, 'browser');

execFileSync('cargo', [
  '+1.93.0', 'build', '--locked', '--package', 'smoldot-light-wasm',
  '--target', target, '--target-dir', targetDir, '--no-default-features', '--profile', profile,
], { cwd: root, stdio: 'inherit' });

// Keep the last complete bundle available while preparing all four replacement files.
const staging = await mkdtemp(join(targetDir, 'observatory-browser-'));
const candidate = join(staging, 'candidate');
const previous = join(staging, 'previous');
let restorePrevious = false;
try {
  await mkdir(candidate);
  const modulePath = join(candidate, 'client.mjs');
  const wasmPath = join(candidate, 'client.wasm');
  await build({
    entryPoints: [join(root, 'wasm-node/javascript/src/no-auto-bytecode-browser.ts')],
    outfile: modulePath,
    bundle: true,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    minify: true,
  });
  await copyFile(join(targetDir, target, profile, 'smoldot_light_wasm.wasm'), wasmPath);
  await copyFile(join(root, 'LICENSE'), join(candidate, 'LICENSE'));
  const version = createHash('sha256')
    .update(await readFile(modulePath))
    .update(await readFile(wasmPath))
    .digest('hex');
  await writeFile(join(candidate, 'client.version'), version + '\n');

  try {
    await rename(output, previous);
    restorePrevious = true;
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  await rename(candidate, output);
  restorePrevious = false;
  console.log(`Built ${output} (${version})`);
} finally {
  if (restorePrevious) await rename(previous, output);
  await rm(staging, { recursive: true, force: true });
}
