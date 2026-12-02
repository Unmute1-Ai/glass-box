import js from "@eslint/js";
import nextTypescript from "eslint-config-next/typescript";
import nextVitals from "eslint-config-next/core-web-vitals";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

// eslint-config-next 16 ships flat configs directly — no FlatCompat shim.
export default tseslint.config(
  { ignores: [".next/**", "node_modules/**", "next-env.d.ts"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  ...nextVitals,
  ...nextTypescript,
  {
    files: ["**/*.tsx"],
    // Plugin comes from nextVitals; we only tighten the rules.
    rules: { ...reactHooks.configs.recommended.rules },
  },
);
