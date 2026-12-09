// @vitest-environment node
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildPolicy, processHtml, renderCaddy, run } from './csp-from-export.mjs';

const sha = (text) => `'sha256-${createHash('sha256').update(text).digest('base64')}'`;

const page = (head, body = '<p>hola</p>') =>
  `<!DOCTYPE html><html lang="es"><head><meta charSet="utf-8"/>${head}</head><body>${body}</body></html>`;

const FLIGHT = 'self.__next_f.push([1,"0:[\\"$\\",\\"div\\"]"])';
const THEME = '.a{color:red}';

describe('processHtml', () => {
  it('hashes every inline script and style with SHA-256', () => {
    const html = page(`<style>${THEME}</style>`, `<script>${FLIGHT}</script><script>window.x=1</script>`);
    const out = processHtml(html, '/login/');
    expect(out.scriptHashes).toEqual(expect.arrayContaining([sha(FLIGHT), sha('window.x=1')]));
    expect(out.scriptHashes).toHaveLength(2);
    expect(out.styleHashes).toEqual([sha(THEME)]);
  });

  it('replaces external scripts with one hashed inline loader', () => {
    const html = page(
      '<link rel="preload" as="script" href="/_next/static/chunks/a.js"/>' +
        '<script src="/_next/static/chunks/a.js" async=""></script>' +
        '<script src="/_next/static/chunks/b.js" async="" noModule=""></script>',
    );
    const out = processHtml(html, '/login/');
    expect(out.html).not.toContain('src="/_next/static/chunks/a.js"');
    expect(out.html).not.toContain('rel="preload"');
    expect(out.html.match(/<script/g)).toHaveLength(1);
    expect(out.html).toContain('/_next/static/chunks/a.js');
    expect(out.html).toContain('/_next/static/chunks/b.js');
    expect(out.scriptHashes).toHaveLength(1);
    const loader = /<script>([\s\S]*?)<\/script>/.exec(out.html)?.[1] ?? '';
    expect(out.scriptHashes[0]).toBe(sha(loader));
    expect(loader).toContain('noModule');
  });

  it('leaves a page without scripts without a loader', () => {
    const out = processHtml(page('<style>p{margin:0}</style>'), '/x/');
    expect(out.html).not.toContain('<script');
    expect(out.scriptHashes).toEqual([]);
    expect(out.styleHashes).toEqual([sha('p{margin:0}')]);
  });

  it.each([
    ['inline event handler', '<button onclick="steal()">x</button>', 'onclick'],
    ['javascript: URL', '<a href="  JavaScript:alert(1)">x</a>', 'javascript:'],
    ['foreign origin script', '<script src="https://cdn.evil.example/x.js"></script>', 'cdn.evil.example'],
    ['protocol-relative script', '<script src="//cdn.evil.example/x.js"></script>', 'cdn.evil.example'],
    ['base tag', '<base href="https://evil.example/"/>', '<base>'],
    ['script with src and body', '<script src="/_next/static/a.js">alert(1)</script>', 'src and inline'],
  ])('fails naming the page on %s', (_name, fragment, reason) => {
    expect(() => processHtml(page(fragment), '/hosts/')).toThrow(/\/hosts\//);
    expect(() => processHtml(page(fragment), '/hosts/')).toThrow(reason);
  });
});

describe('buildPolicy', () => {
  const csp = buildPolicy({ scriptHashes: ["'sha256-AAA='"], styleHashes: ["'sha256-BBB='"] });
  const directive = (name) => csp.split(';').map((d) => d.trim()).find((d) => d.startsWith(`${name} `)) ?? '';

  it('allows scripts only by hash plus strict-dynamic', () => {
    expect(directive('script-src')).toBe("script-src 'strict-dynamic' 'sha256-AAA='");
    expect(directive('style-src')).toBe("style-src 'self' 'sha256-BBB='");
  });

  it('denies everything not listed and never uses unsafe-*', () => {
    expect(csp).not.toContain('unsafe-');
    expect(directive('default-src')).toBe("default-src 'none'");
    expect(directive('connect-src')).toBe("connect-src 'self'");
    expect(directive('img-src')).toBe("img-src 'self' data:");
    expect(directive('font-src')).toBe("font-src 'self'");
    expect(directive('base-uri')).toBe("base-uri 'none'");
    expect(directive('form-action')).toBe("form-action 'self'");
    expect(directive('frame-ancestors')).toBe("frame-ancestors 'none'");
  });
});

describe('renderCaddy', () => {
  it('emits the default policy and one matcher per page, index aliases included', () => {
    const caddy = renderCaddy({
      '/': "default-src 'none'; script-src 'sha256-R='",
      '/login/': "default-src 'none'; script-src 'sha256-L='",
    });
    expect(caddy).toContain('header Content-Security-Policy "default-src \'none\'; frame-ancestors \'none\'"');
    expect(caddy).toContain('@csp_login path /login/ /login/index.html');
    expect(caddy).toContain('@csp_root path / /index.html');
    expect(caddy).toContain('header @csp_login Content-Security-Policy "default-src \'none\'; script-src \'sha256-L=\'"');
    expect(caddy.indexOf('header Content-Security-Policy')).toBeLessThan(caddy.indexOf('@csp_login'));
  });
});

describe('run', () => {
  const dirs = [];
  afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
  const exportDir = (files) => {
    const dir = mkdtempSync(join(tmpdir(), 'shield-out-'));
    dirs.push(dir);
    for (const [name, content] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, name)), { recursive: true });
      writeFileSync(join(dir, name), content);
    }
    return dir;
  };

  it('rewrites pages and writes csp.caddy and csp.json', () => {
    const dir = exportDir({
      'index.html': page('<script src="/_next/static/a.js" async=""></script>'),
      'login/index.html': page('<style>.b{top:0}</style>', `<script>${FLIGHT}</script>`),
    });
    run(dir);
    const json = JSON.parse(readFileSync(join(dir, '_shield/csp.json'), 'utf8'));
    expect(Object.keys(json.pages).sort()).toEqual(['/', '/login/']);
    expect(json.pages['/login/']).toContain(sha(FLIGHT));
    expect(json.pages['/login/']).toContain(sha('.b{top:0}'));
    expect(json.default).toBe("default-src 'none'; frame-ancestors 'none'");
    expect(readFileSync(join(dir, '_shield/csp.caddy'), 'utf8')).toContain('@csp_login path /login/ /login/index.html');
    expect(readFileSync(join(dir, 'index.html'), 'utf8')).not.toContain('src="/_next/static/a.js"');
  });

  it('fails the whole build naming every offending page and writes nothing', () => {
    const dir = exportDir({
      'index.html': page('<p>ok</p>'),
      'hosts/index.html': page('', '<button onclick="x()">x</button>'),
      'audit/index.html': page('<script src="https://evil.example/x.js"></script>'),
    });
    expect(() => run(dir)).toThrow(/\/hosts\/[\s\S]*\/audit\/|\/audit\/[\s\S]*\/hosts\//);
    expect(() => readFileSync(join(dir, '_shield/csp.caddy'))).toThrow();
  });
});
