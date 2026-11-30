/**
 * Isolated browser acceptance harness; NEVER a publishing entry point.
 * Uses the real built frontend, production router and engine with a test-only
 * public anchor in a temporary package copy. Workspace/production keys never
 * change. All submitted fixtures are public synthetic data.
 */
import express from 'express';
import { cpSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { reportVerificationRoutes } from '../server/reportVerification';

const root = resolve(import.meta.dirname, '..');
const directory = mkdtempSync(join(tmpdir(), 'verifier-browser-'));
const packageDir = join(directory, 'mcp_authscan');
cpSync(join(root, 'mcp_authscan'), packageDir, { recursive: true,
  filter: path => !path.includes('__pycache__') && !path.includes('/.venv') });
const fixtureDir = join(root, 'tests/fixtures', process.env.VERIFIER_FIXTURE_SET || 'verifier-1.1.52');
const testKeys = JSON.parse(readFileSync(join(fixtureDir, 'keys.json'), 'utf8')).keys;
const history = JSON.parse(readFileSync(join(packageDir, 'key_history.json'), 'utf8'));
// Keep historical public keys so both supported sample reports are also checked.
history.keys.push(...testKeys.map((key: object) => ({ ...key, status: 'active' })));
const raw = JSON.stringify(history);
writeFileSync(join(packageDir, 'key_history.json'), raw);
const pin = createHash('sha256').update(raw).digest('hex');
const verifier = join(packageDir, 'verification.py');
writeFileSync(verifier, readFileSync(verifier, 'utf8').replace(
  /KEY_HISTORY_SHA256 = "[a-f0-9]{64}"/, `KEY_HISTORY_SHA256 = "${pin}"`));
process.chdir(directory);
const app = express();
app.use('/api', reportVerificationRoutes());
app.use('/synthetic-fixtures', express.static(fixtureDir));
app.use(express.static(join(root, 'build/client')));
app.get('/verify', (_req, res) => res.sendFile(join(root, 'build/client/index.html')));
const server = app.listen(5000, '0.0.0.0', () => {
  console.log('ISOLATED SYNTHETIC BROWSER TEST on 5000; test anchor only; no application or customer database.');
});
function shutdown() {
  server.closeAllConnections();
  server.close(() => { rmSync(directory, { recursive: true, force: true }); process.exit(0); });
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
