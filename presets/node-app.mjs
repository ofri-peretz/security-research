// Stack preset for any Node/TS repo: the two core plugins plus one plugin per library the repo
// actually depends on (an inert plugin is noise). `sr review` builds it from the repo's manifests.
import fs from 'node:fs';
import path from 'node:path';

// library a repo depends on → the plugin that knows it
const BY_DEP = {
  express: 'express-security',
  '@nestjs/core': 'nestjs-security',
  jsonwebtoken: 'jwt-security',
  jose: 'jwt-security',
  pg: 'postgresql-security',
  mongodb: 'mongodb-security',
  mongoose: 'mongodb-security',
  mysql2: 'mysql-security',
  mysql: 'mysql-security',
  '@prisma/client': 'prisma-security',
  sequelize: 'sequelize-security',
  typeorm: 'typeorm-security',
  knex: 'knex-security',
  'drizzle-orm': 'drizzle-security',
  sqlite3: 'sqlite-security',
  'better-sqlite3': 'sqlite-security',
  '@supabase/supabase-js': 'supabase-security',
  openai: 'openai-security',
  '@anthropic-ai/sdk': 'anthropic-security',
  ai: 'vercel-ai-security',
  '@google/generative-ai': 'gemini-security',
  '@google/genai': 'gemini-security',
  '@grpc/grpc-js': 'grpc-security',
  '@types/aws-lambda': 'lambda-security',
  '@middy/core': 'lambda-security',
  '@modelcontextprotocol/sdk': 'mcp-sdk-security',
  react: 'browser-security',
  vue: 'browser-security',
};
const CORE = ['node-security', 'secure-coding'];
const SKIP = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.next',
  'vendor',
]);

export function walk(dir, keep, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP.has(e.name)) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, keep, out);
    else if (keep(e.name)) out.push(p);
  }
  return out;
}

/** Plugin short names this repo needs, from every package.json outside node_modules. */
export function detectPlugins(root) {
  const deps = new Set();
  for (const f of walk(root, (n) => n === 'package.json')) {
    try {
      const m = JSON.parse(fs.readFileSync(f, 'utf8'));
      for (const k of ['dependencies', 'devDependencies', 'peerDependencies'])
        Object.keys(m[k] ?? {}).forEach((d) => deps.add(d));
    } catch {}
  }
  return [
    ...new Set([...CORE, ...[...deps].map((d) => BY_DEP[d]).filter(Boolean)]),
  ];
}

const flat = (c) => (Array.isArray(c) ? c : [c]);

/** Flat config for the detected plugins. A plugin that isn't installed is reported, not fatal. */
export async function nodeApp(root, level = 'recommended') {
  const loaded = {};
  const missing = [];
  for (const short of detectPlugins(root)) {
    const name = `eslint-plugin-${short}`;
    try {
      // eslint-disable-next-line node-security/no-dynamic-dependency-loading -- name is eslint-plugin-<short>, short from our own BY_DEP/CORE constants
      const m = await import(name);
      loaded[name] = m.default ?? m;
    } catch {
      missing.push(name);
    }
  }
  let ts = null;
  try {
    ts = (await import('@typescript-eslint/parser')).default;
  } catch {}
  const config = [
    { languageOptions: { ecmaVersion: 'latest', sourceType: 'module' } },
    { files: ['**/*.cjs'], languageOptions: { sourceType: 'commonjs' } },
    ...(ts
      ? [
          {
            files: ['**/*.ts', '**/*.tsx', '**/*.mts', '**/*.cts'],
            languageOptions: { parser: ts },
          },
        ]
      : []),
    {
      files: ['**/*.jsx', '**/*.tsx'],
      languageOptions: { parserOptions: { ecmaFeatures: { jsx: true } } },
    },
    ...Object.values(loaded).flatMap((p) => flat(p.configs[level])),
  ];
  return { config, plugins: Object.keys(loaded), missing, ts: !!ts };
}
