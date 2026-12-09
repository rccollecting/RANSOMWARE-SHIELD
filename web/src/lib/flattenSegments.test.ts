// @vitest-environment node
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
// @ts-expect-error -- script de build en JS sin tipos
import { flatten } from "../../scripts/flatten-segments.mjs";

describe("flatten-segments (export estático de Next)", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });

  function tree(files: Record<string, string>): string {
    const root = mkdtempSync(join(tmpdir(), "flatten-"));
    dirs.push(root);
    for (const [rel, body] of Object.entries(files)) {
      const p = join(root, ...rel.split("/"));
      mkdirSync(join(p, ".."), { recursive: true });
      writeFileSync(p, body);
    }
    return root;
  }

  it("copia cada payload de segmento al nombre con puntos que pide el router", () => {
    const out = tree({
      "index.html": "<html>",
      "__next._tree.txt": "tree",
      "__next.!KGNvbnNvbGUp/__PAGE__.txt": "root-page",
      "hosts/index.html": "<html>",
      "hosts/__next.!KGNvbnNvbGUp/hosts/__PAGE__.txt": "hosts-page",
      "hosts/detail/__next.!KGNvbnNvbGUp/hosts/detail/__PAGE__.txt": "detail-page",
    });
    expect(flatten(out)).toBe(3);
    expect(readFileSync(join(out, "__next.!KGNvbnNvbGUp.__PAGE__.txt"), "utf8")).toBe("root-page");
    expect(readFileSync(join(out, "hosts", "__next.!KGNvbnNvbGUp.hosts.__PAGE__.txt"), "utf8")).toBe("hosts-page");
    expect(readFileSync(join(out, "hosts", "detail", "__next.!KGNvbnNvbGUp.hosts.detail.__PAGE__.txt"), "utf8")).toBe(
      "detail-page",
    );
  });

  it("es idempotente y no toca un build que ya usa nombres con puntos", () => {
    const out = tree({ "hosts/__next.!KGNvbnNvbGUp.hosts.__PAGE__.txt": "ya-plano", "__next._tree.txt": "t" });
    expect(flatten(out)).toBe(0);
    expect(flatten(out)).toBe(0);
  });
});
