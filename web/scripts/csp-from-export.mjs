#!/usr/bin/env node
// Postbuild step for the static console export (design 19.6, ADR 19).
//
// For every page in out/: hash each inline script/style (SHA-256), replace the external
// <script src> tags with ONE hashed inline loader (so 'strict-dynamic' lets the chunks
// run), and fail the build on anything a strict CSP cannot allow. Then emit the per-page
// policies for Caddy (out/_shield/csp.caddy) and as data (out/_shield/csp.json).
import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, posix, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defaultTreeAdapter as tree, html as htmlSpec, parse, serialize } from 'parse5';

export const DEFAULT_POLICY = "default-src 'none'; frame-ancestors 'none'";

const SHIELD_DIR = '_shield';
const FOREIGN_URL = /^([a-z][a-z0-9+.-]*:|\/\/)/i;

const sha256 = (text) => `'sha256-${createHash('sha256').update(text).digest('base64')}'`;

const attr = (node, name) => node.attrs?.find((a) => a.name === name)?.value;
const elements = (node) =>
  (node.childNodes ?? []).flatMap((child) => (child.tagName ? [child, ...elements(child)] : elements(child)));
const textOf = (node) => node.childNodes.map((c) => c.value ?? '').join('');

const isJavascriptUrl = (value) =>
  // Browsers strip ASCII whitespace and control characters inside the scheme.
  value.replaceAll(/[\u0000- ]/g, '').toLowerCase().startsWith('javascript:');

function assertStrictSafe(els, page) {
  const fail = (reason) => {
    throw new Error(`${page}: ${reason}`);
  };
  for (const el of els) {
    if (el.tagName === 'base') fail('<base> is not allowed');
    for (const { name, value } of el.attrs) {
      if (name.startsWith('on')) fail(`inline event handler "${name}" on <${el.tagName}>`);
      if (isJavascriptUrl(value)) fail(`javascript: URL in "${name}" on <${el.tagName}>`);
    }
    if (el.tagName === 'script') {
      const src = attr(el, 'src');
      if (src === undefined) continue;
      if (FOREIGN_URL.test(src.trim())) fail(`script from another origin: ${src}`);
      if (textOf(el).trim() !== '') fail('script with src and inline content');
    }
  }
}

const isScriptPreload = (el) =>
  el.tagName === 'link' &&
  ((attr(el, 'rel') ?? '').split(/\s+/).includes('modulepreload') ||
    ((attr(el, 'rel') ?? '').split(/\s+/).includes('preload') && attr(el, 'as') === 'script'));

function loaderSource(scripts) {
  const list = JSON.stringify(scripts).replaceAll('<', '\\u003c');
  return (
    '(function(l){for(var i=0;i<l.length;i++){var d=l[i],s=document.createElement("script");' +
    's.src=d.src;s.async=true;if(d.type)s.type=d.type;if(d.noModule)s.noModule=true;' +
    'if(d.crossOrigin!==undefined)s.crossOrigin=d.crossOrigin;document.head.appendChild(s)}})(' +
    list +
    ')'
  );
}

/** Pure: one page of HTML in, rewritten HTML plus the hashes its policy needs. */
export function processHtml(source, page) {
  const doc = parse(source);
  const els = elements(doc);
  assertStrictSafe(els, page);

  const scriptHashes = [];
  const styleHashes = [];
  const external = [];

  for (const el of els) {
    if (isScriptPreload(el)) {
      tree.detachNode(el);
    } else if (el.tagName === 'script' && attr(el, 'src') !== undefined) {
      external.push(el);
    } else if (el.tagName === 'script') {
      scriptHashes.push(sha256(textOf(el)));
    } else if (el.tagName === 'style') {
      styleHashes.push(sha256(textOf(el)));
    }
  }

  if (external.length > 0) {
    const descriptors = external.map((el) => ({
      src: attr(el, 'src'),
      ...(attr(el, 'type') !== undefined && { type: attr(el, 'type') }),
      ...(attr(el, 'nomodule') !== undefined && { noModule: true }),
      ...(attr(el, 'crossorigin') !== undefined && { crossOrigin: attr(el, 'crossorigin') }),
    }));
    const code = loaderSource(descriptors);
    const loader = tree.createElement('script', htmlSpec.NS.HTML, []);
    tree.insertText(loader, code);
    tree.insertBefore(external[0].parentNode, loader, external[0]);
    external.forEach((el) => tree.detachNode(el));
    scriptHashes.push(sha256(code));
  }

  return { html: serialize(doc), scriptHashes, styleHashes };
}

/** Pure: the strict policy of one page. */
export function buildPolicy({ scriptHashes, styleHashes }) {
  return [
    "default-src 'none'",
    ["script-src 'strict-dynamic'", ...scriptHashes].join(' '),
    ["style-src 'self'", ...styleHashes].join(' '),
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    'upgrade-insecure-requests',
  ].join('; ');
}

const matcherName = (path) => `csp_${path.replaceAll(/[^a-z0-9]+/gi, '_').replaceAll(/^_|_$/g, '') || 'root'}`;

/** Pure: Caddy snippet. The default goes first so the per-page `header` (later) overrides it. */
export function renderCaddy(pages) {
  const lines = [
    '# Generated by web/scripts/csp-from-export.mjs. Do not edit.',
    `header Content-Security-Policy "${DEFAULT_POLICY}"`,
  ];
  for (const [path, policy] of Object.entries(pages)) {
    const aliases = path.endsWith('/') ? [path, `${path}index.html`] : [path];
    lines.push(`@${matcherName(path)} path ${aliases.join(' ')}`);
    lines.push(`header @${matcherName(path)} Content-Security-Policy "${policy}"`);
  }
  return `${lines.join('\n')}\n`;
}

function htmlFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name === SHIELD_DIR) return [];
    const full = join(dir, entry.name);
    if (entry.isDirectory()) return htmlFiles(full);
    return entry.name.endsWith('.html') ? [full] : [];
  });
}

const pagePath = (outDir, file) => {
  const rel = relative(outDir, file).split(sep).join('/');
  if (rel === 'index.html') return '/';
  return rel.endsWith('/index.html') ? `/${posix.dirname(rel)}/` : `/${rel}`;
};

/** Rewrites every page in outDir and writes the policies. Writes nothing if any page fails. */
export function run(outDir) {
  const pages = {};
  const rewritten = [];
  const errors = [];
  for (const file of htmlFiles(outDir)) {
    const page = pagePath(outDir, file);
    try {
      const result = processHtml(readFileSync(file, 'utf8'), page);
      pages[page] = buildPolicy(result);
      rewritten.push([file, result.html]);
    } catch (error) {
      errors.push(error.message);
    }
  }
  if (errors.length > 0) throw new Error(`CSP build check failed:\n${errors.join('\n')}`);

  for (const [file, content] of rewritten) writeFileSync(file, content);
  mkdirSync(join(outDir, SHIELD_DIR), { recursive: true });
  writeFileSync(join(outDir, SHIELD_DIR, 'csp.caddy'), renderCaddy(pages));
  writeFileSync(
    join(outDir, SHIELD_DIR, 'csp.json'),
    `${JSON.stringify({ default: DEFAULT_POLICY, pages }, null, 2)}\n`,
  );
  return pages;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const outDir = process.argv[2] ?? 'out';
  try {
    const pages = run(outDir);
    console.log(`csp-from-export: ${Object.keys(pages).length} pages in ${outDir}`);
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
