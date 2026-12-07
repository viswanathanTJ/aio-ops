// Owned by M0d (contracts §l A12). Runs the whole suite at phone sizes without editing the
// frozen playwright.config.ts: same settings, two Chromium projects with phone device profiles.
// The iPhone profile runs in Chromium (CDP virtual authenticators are Chromium-only).
import { defineConfig } from '@playwright/test';
import base from '../playwright.config.ts';
import { mobile } from './m0d-mobile.ts';

export default defineConfig({
  ...base,
  testDir: '.',
  outputDir: '../test-results/mobile',
  projects: [
    { name: 'pixel-7', use: { ...mobile('Pixel 7'), browserName: 'chromium' } },
    { name: 'iphone-14', use: { ...mobile('iPhone 14'), browserName: 'chromium' } }
  ]
});
