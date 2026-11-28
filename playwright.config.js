import {defineConfig} from '@playwright/test';
export default defineConfig({testDir:'./tests/e2e',workers:1,timeout:120000,expect:{timeout:15000},use:{baseURL:process.env.E2E_URL||'http://localhost:8788/',channel:'chromium',trace:'retain-on-failure'},reporter:'list'});
