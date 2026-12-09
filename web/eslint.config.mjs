import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

export default defineConfig([
  ...nextVitals,
  ...nextTs,
  {
    rules: {
      // Nunca HTML crudo: todo lo que viene del agente es dato no confiable.
      "react/no-danger": "error",
      "no-restricted-syntax": [
        "error",
        {
          selector: "MemberExpression[property.name='innerHTML']",
          message: "No uses innerHTML: renderizá texto con React.",
        },
      ],
    },
  },
  globalIgnores([".next/**", "out/**", "next-env.d.ts", "node_modules/**"]),
]);
