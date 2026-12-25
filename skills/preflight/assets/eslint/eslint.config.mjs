// The bug-finding rules of ESLint plus one complexity limit, the same 15 that the Python quality gate uses.
// Formatting is left to the repository. The repository's own ESLint configuration is not read.
import js from "@eslint/js";
import tsPlugin from "@typescript-eslint/eslint-plugin";
import tsParser from "@typescript-eslint/parser";
import * as astroParser from "astro-eslint-parser";

const rules = {
  ...js.configs.recommended.rules,
  complexity: ["error", 15],
  "no-empty": "error", // an empty catch needs a comment that says why the error may disappear
  "no-irregular-whitespace": ["error", { skipStrings: true, skipTemplates: true, skipRegExps: true, skipComments: true }],
  "no-control-regex": "off", // stripping control characters is what such a pattern is for
  "no-undef": "off", // needs a list of globals per file; TypeScript and the tests cover it
  "no-unused-vars": "off",
  "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", caughtErrors: "none" }],
};
const plugins = { "@typescript-eslint": tsPlugin };

export default [
  { ignores: ["**/node_modules/**", "**/dist/**", "**/*.min.js"] },
  {
    files: ["**/*.{js,mjs,cjs,jsx,ts,mts,cts,tsx}"],
    languageOptions: { parser: tsParser, ecmaVersion: "latest", sourceType: "module" },
    linterOptions: { reportUnusedDisableDirectives: "off" },
    plugins,
    rules: { ...rules, "no-redeclare": "off", "no-dupe-class-members": "off" }, // TypeScript overloads
  },
  {
    files: ["**/*.astro"],
    languageOptions: { parser: astroParser, parserOptions: { parser: tsParser }, sourceType: "module" },
    plugins,
    rules: { ...rules, "@typescript-eslint/no-unused-vars": "off" }, // the parser does not see uses in the template
  },
];
