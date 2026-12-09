// Después de `next build` (output: "export"): Next 16 escribe los payloads
// por segmento en subcarpetas, por ejemplo
//   out/hosts/__next.!KGNvbnNvbGUp/hosts/__PAGE__.txt
// pero el router del navegador los pide con puntos:
//   /hosts/__next.!KGNvbnNvbGUp.hosts.__PAGE__.txt
// En un hosting estático ese archivo no existe y la navegación entre páginas
// no hace nada. Este paso agrega una copia con el nombre que pide el router.
// Es idempotente y no toca nada si el build ya usa nombres con puntos.
import { copyFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

/** Devuelve [origen, destino] de cada copia necesaria bajo outDir. */
export function planFlatten(outDir) {
  const plan = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (!statSync(full).isDirectory()) continue;
      if (name.startsWith("__next.")) {
        for (const file of listFiles(full)) {
          const rel = relative(full, file).split(sep).join(".");
          plan.push([file, join(dir, `${name}.${rel}`)]);
        }
      } else {
        walk(full);
      }
    }
  };
  walk(outDir);
  return plan;
}

function listFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...listFiles(full));
    else out.push(full);
  }
  return out;
}

export function flatten(outDir) {
  const plan = planFlatten(outDir);
  for (const [from, to] of plan) copyFileSync(from, to);
  return plan.length;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const outDir = process.argv[2] ?? "out";
  if (!existsSync(outDir)) {
    console.error(`flatten-segments: no existe ${outDir}`);
    process.exit(1);
  }
  const n = flatten(outDir);
  console.log(`flatten-segments: ${n} payload(s) de segmento con nombre de ruta del router`);
}
