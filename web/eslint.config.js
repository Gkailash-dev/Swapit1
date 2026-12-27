import js from '@eslint/js';
import react from 'eslint-plugin-react';
import hooks from 'eslint-plugin-react-hooks';
import globals from 'globals';

export default [
  { ignores: ['dist'] },
  js.configs.recommended,
  hooks.configs.flat.recommended,
  {
    files: ['**/*.{js,jsx}'],
    plugins: { react },
    languageOptions: { globals: globals.browser, parserOptions: { ecmaFeatures: { jsx: true } } },
    rules: { 'react/jsx-uses-vars': 'error', 'react/jsx-key': 'error' },
  },
];
