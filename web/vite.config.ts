import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { svelteTesting } from '@testing-library/svelte/vite';
import { defineConfig } from 'vitest/config';

// SvelteKit 3 reads its configuration from the plugin; there is no svelte.config.js.
export default defineConfig({
  plugins: [
    sveltekit({
      // Component CSS ships in .css files: the server's CSP has no 'unsafe-inline' for styles.
      compilerOptions: { css: 'external' },
      adapter: adapter({ pages: 'build', assets: 'build', fallback: 'index.html', precompress: false, strict: true }),
      prerender: { entries: [] }
    }),
    svelteTesting()
  ],
  // Never inline assets: the CSP allows fonts from 'self' only, not data: URIs.
  build: { assetsInlineLimit: 0 },
  server: { proxy: { '/api': 'http://127.0.0.1:8484' } },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.ts'],
    setupFiles: ['src/test-setup.ts']
  }
});
