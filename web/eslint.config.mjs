import coreWebVitals from 'eslint-config-next/core-web-vitals';
import typescript from 'eslint-config-next/typescript';

const config = [
  { ignores: ['.next/**', 'node_modules/**', 'next-env.d.ts'] },
  ...coreWebVitals,
  ...typescript,
  {
    rules: {
      // Security: no raw HTML injection, and no durable client storage of session data.
      'react/no-danger': 'error',
      'no-restricted-globals': ['error', 'localStorage'],
      'no-restricted-properties': [
        'error',
        { object: 'window', property: 'localStorage', message: 'Never persist session data in localStorage.' },
      ],
    },
  },
];

export default config;
