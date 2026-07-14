import * as esbuild from 'esbuild';
import { copyFileSync, mkdirSync } from 'fs';

const watch = process.argv.includes('--watch');

/** @type {esbuild.BuildOptions} */
const common = {
  bundle: true,
  format: 'esm',
  target: 'es2022',
  sourcemap: true,
  outbase: 'src',
  outdir: 'dist',
};

const entries = [
  { entryPoints: ['src/background/sw.ts'], ...common },
  { entryPoints: ['src/content/bootstrap.ts'], ...common },
  { entryPoints: ['src/popup/popup.ts'], ...common },
];

if (watch) {
  for (const entry of entries) {
    const ctx = await esbuild.context(entry);
    await ctx.watch();
  }
  console.log('[esbuild] watching...');
} else {
  await Promise.all(entries.map(e => esbuild.build(e)));
  // Copy static assets to dist.
  mkdirSync('dist/popup', { recursive: true });
  copyFileSync('src/popup/popup.html', 'dist/popup/popup.html');
  mkdirSync('dist/content', { recursive: true });
  copyFileSync('src/content/fetch-hook.js', 'dist/content/fetch-hook.js');
  mkdirSync('dist/blocked', { recursive: true });
  copyFileSync('src/blocked/blocked.html', 'dist/blocked/blocked.html');
  console.log('[esbuild] done');
}
