import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const suites = [
  'nonnav-tests.mjs',
  'identity-tests.mjs',
  'public-page-tests.mjs',
  'dummy-page-tests.mjs',
  'dashboard-integrity-tests.mjs',
  'cookie-guards-tests.mjs',
  'integration-tests.mjs',
];

// Each suite replaces global fetch and has its own isolated module state.
// Run in separate processes, serially, and preserve any failure status for CI.
for (const suite of suites) {
  console.log('\nRunning ' + suite);
  const result = spawnSync(process.execPath, [path.join(here, suite)], {
    stdio: 'inherit',
  });
  if (result.error) console.error(result.error.message);
  if (result.signal) console.error(suite + ' terminated by ' + result.signal);
  if (result.status !== 0 && !process.exitCode) {
    process.exitCode = result.status || 1;
  }
}
