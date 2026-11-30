// Stack preset: an MCP server written in JavaScript. ESLint flat config composing our plugins.
// `sr hunt` and `sr scan` both lint with it; scripts/lab-expectations.json (ai-1) holds what
// it must and mustn't report on the MCP lab.
import nodeSecurity from 'eslint-plugin-node-security';
import secureCoding from 'eslint-plugin-secure-coding';
import mcpSdkSecurity from 'eslint-plugin-mcp-sdk-security';

export const PLUGINS = {
  'eslint-plugin-node-security': nodeSecurity,
  'eslint-plugin-secure-coding': secureCoding,
  'eslint-plugin-mcp-sdk-security': mcpSdkSecurity,
};

const flat = (c) => (Array.isArray(c) ? c : [c]);

/** level: 'recommended' (default) or 'strict', which is ~10x noisier on third-party code. */
export function mcpServer(level = 'recommended') {
  return [
    {
      files: ['**/*.js', '**/*.mjs'],
      languageOptions: { ecmaVersion: 'latest', sourceType: 'module' },
    },
    {
      files: ['**/*.cjs'],
      languageOptions: { ecmaVersion: 'latest', sourceType: 'commonjs' },
    },
    ...Object.values(PLUGINS).flatMap((p) => flat(p.configs[level])),
  ];
}

export const PRESETS = { 'mcp-server': mcpServer };
