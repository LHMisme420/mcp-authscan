import { createHash } from 'node:crypto';
import { readdir, readFile, lstat } from 'node:fs/promises';
import path from 'node:path';

export const frontendModules = [
  'client/src/main.tsx', 'client/src/App.tsx',
  'client/src/Assessments.tsx', 'client/src/RequestAssessment.tsx',
  'client/src/writtenScopeMailto.ts',
  'client/src/SampleReport.tsx',
];
export const serverModules = ['server/index.ts', 'server/assessmentInquiry.ts', 'shared/assessmentInquiry.ts', 'server/scopeStore.ts', 'shared/writtenScope.ts'];
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const fail = message => { throw new Error(`WEB_BUILD_INTEGRITY: ${message}`); };

async function filesIn(root, directory) {
  const files = [];
  for (const entry of (await readdir(path.join(root, directory), { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name, 'en'))) {
    const name = `${directory}/${entry.name}`;
    if (entry.isSymbolicLink()) fail(`Symlink is not a supported release input: ${name}`);
    if (entry.isDirectory()) files.push(...await filesIn(root, name));
    else if (entry.isFile()) files.push(name);
  }
  return files;
}

async function fingerprints(root, files) {
  const result = {};
  for (const name of [...files].sort()) {
    if (!(await lstat(path.join(root, name))).isFile()) fail(`Expected a regular file: ${name}`);
    result[name] = hash(await readFile(path.join(root, name)));
  }
  return result;
}

/** Hash actual staged bytes, not a Git revision label or the old compiled output. */
export async function sourceSnapshot(root) {
  const files = [
    'package.json', 'package-lock.json', 'vite.config.ts', 'client/index.html',
    'app.py', 'requirements-runtime.txt', '.replitignore',
    'mcp_authscan/report_verify.py', 'mcp_authscan/scan_report.py',
    'mcp_authscan/verify_upload.py',
    // The site's verdicts are decided by this engine and its pinned data files.
    'mcp_authscan/verification.py', 'mcp_authscan/key_history.json',
    'mcp_authscan/deployment_record.py',
    'mcp_authscan/probe_set_catalog.json', 'mcp_authscan/releases.py',
    'mcp_authscan/report_evidence_validation.py',
    'mcp_authscan/findings_schema.py', 'mcp_authscan/monolith.py',
    'mcp_authscan/scanner.py', 'mcp_authscan/repository_scan.py',
    'scripts/deployment-build.sh', 'scripts/deployment-web.mjs',
    'scripts/build-web.mjs', 'scripts/web-build-integrity.mjs',
    ...await filesIn(root, 'client/src'),
    ...await filesIn(root, 'client/public'),
    ...await filesIn(root, 'server'),
    ...await filesIn(root, 'shared'),
  ];
  const inputs = await fingerprints(root, files);
  return { fingerprint: hash(JSON.stringify(inputs)), files: inputs };
}

export async function assertSource(root, expected) {
  const snapshot = await sourceSnapshot(root);
  if (expected && !/^[a-f0-9]{64}$/.test(expected)) fail('Expected source fingerprint must be a SHA-256 digest.');
  if (expected && expected !== snapshot.fingerprint) {
    // File hashes, not contents, allow a failed publish's actual staging inputs
    // to be compared with the approved workspace inventory.
    console.error(JSON.stringify({ event: 'web_build_source_mismatch', actual: snapshot }));
    fail(`Staged source differs from the approved publish fingerprint. Expected ${expected}; got ${snapshot.fingerprint}. No build or database operation was started.`);
  }
  const app = await readFile(path.join(root, 'client/src/App.tsx'), 'utf8');
  for (const [route, component] of [['/assessments', 'Assessments'], ['/request-assessment', 'RequestAssessment'], ['/sample-report', 'SampleReport']]) {
    if (!app.includes(`path="${route}" component={${component}}`)) fail(`Missing actual route binding: ${route}`);
  }
  const server = await readFile(path.join(root, 'server/index.ts'), 'utf8');
  if (!server.includes("app.use('/contact', assessmentInquiryRoutes())")) fail('Inquiry router is not mounted.');
  const handler = await readFile(path.join(root, 'server/assessmentInquiry.ts'), 'utf8');
  if (!/router\.post\(\s*route/.test(handler) || !handler.includes("'/assessment'") ||
      !handler.includes("'/scope'") || !server.includes("assessmentInquiryRoutes({ kind: 'scope' })")) fail('Inquiry POST handlers are missing.');
  return snapshot;
}

export async function artifactSnapshot(root) {
  return fingerprints(root, [...await filesIn(root, 'build/client'), 'build/server/index.js', 'build/server/home.html']);
}

export async function assertArtifacts(root, graphs) {
  // Public downloads, especially signed reports, must ship byte-for-byte.
  for (const name of await filesIn(root, 'client/public')) {
    const output = `build/client/${name.slice('client/public/'.length)}`;
    let copied;
    try {
      copied = await readFile(path.join(root, output));
    } catch (error) {
      if (error.code === 'ENOENT') fail(`Missing copied public asset: ${output}`);
      throw error;
    }
    if (!copied.equals(await readFile(path.join(root, name)))) {
      fail(`Copied public asset differs from source: ${output}`);
    }
  }
  for (const [modules, actual] of [[frontendModules, graphs.frontend], [serverModules, graphs.server]]) {
    for (const name of modules) if (!actual?.includes(name)) fail(`Required module was not compiled: ${name}`);
  }
  const html = await readFile(path.join(root, 'build/client/index.html'), 'utf8');
  const scripts = [...html.matchAll(/<script\b[^>]*\bsrc="(\/assets\/[^"]+\.js)"/g)].map(match => match[1]);
  if (!scripts.length) fail('Built HTML has no local JavaScript entry.');
  let client = '';
  for (const name of scripts) {
    if (!/^\/assets\/[A-Za-z0-9_.-]+\.js$/.test(name)) fail('Unexpected script output path.');
    client += await readFile(path.join(root, 'build/client', name.slice(1)), 'utf8');
  }
  for (const marker of [
    '/assessments', '/request-assessment', '/sample-assessment', '/sample-report',
    'See a sample report',
    'Email us to request an assessment', 'mailto:lhmisme2011@gmail.com',
    '/assessment', '1750 dollars', '3500 dollars',
    'Independent MCP security assessments', 'Single-server assessment',
    'Full assessment', 'Start an assessment',
    encodeURIComponent('Written assessment request — MCP security assessment'),
    'Your email app should open with a plain-text draft. It has not been sent; review it and press Send.',
    'A server or fleet, one written report, one retest, and the written scope agreed by email before testing.',
    'SAMPLE ASSESSMENT REPORT',
    'zero-auth, 15 tools listed with no authentication, tool-call probe not run.',
    'MCP security assessment your buyer',
    'How the report stands up', 'MATCH', 'DIVERGENCE', 'NOT REPRODUCIBLE',
  ]) if (!client.includes(marker)) fail(`Generated frontend lacks required content: ${marker}`);
  if (client.includes('Synthetic Demonstration — Not a Real Client Assessment.') ||
      client.includes('View synthetic sample report') || client.includes('tool-call probe not run,… Show more')) {
    fail('Generated frontend contains a retired synthetic sample or truncated report.');
  }
  // Only the two owner-approved, one-time assessment links are permitted.
  const assessmentCheckouts = new Set([
    'https://buy.stripe.com/8x2bJ18pI9tP9Dq64E7Vm01',
    'https://buy.stripe.com/dRmfZh35o6hDcPCakU7Vm02',
  ]);
  for (const [url] of client.matchAll(/https:\/\/buy\.stripe\.com\/[A-Za-z0-9_/-]+/g)) {
    if (!assessmentCheckouts.has(url)) fail('Generated frontend includes a retired recurring checkout link.');
  }
  if (!html.includes('Independent MCP Security Assessments | MCP AuthScan')) fail('Generated HTML uses an old homepage template.');
  const homepage = await readFile(path.join(root, 'build/server/home.html'), 'utf8');
  const closing = homepage.match(/<div class="scope-closing-block">([\s\S]*?)<\/div><\/div>/)?.[1];
  if (!closing) fail('Generated homepage is missing its actual closing block HTML.');
  const links = [...closing.matchAll(/<a\b[^>]*href="([^"]+)"[^>]*>([^<]+)<\/a>/g)];
  if (links.length !== 3 || links[0][1] !== '/scope' || links[0][2] !== 'Start a scope request' ||
      links[1][1] !== '/sample-report' || links[1][2] !== 'See a sample report' ||
      !links[2][1].startsWith('mailto:lhmisme2011@gmail.com?') || links[2][2] !== 'Email Leroy') {
    fail('Generated homepage lacks the three ordered native closing anchors.');
  }
  const server = await readFile(path.join(root, 'build/server/index.js'), 'utf8');
  if (!/app\.use\(["']\/contact["'],\s*assessmentInquiryRoutes\(\)\)/.test(server) ||
      !/router\.post\(\s*route/.test(server) ||
      !server.includes('"/assessment"') || !server.includes('"/scope"') ||
      !server.includes('vata_assessment_scope_requests') || !server.includes('INQUIRY_DELIVERY_UNAVAILABLE')) {
    fail('Generated server lacks the mounted inquiry delivery handler.');
  }
  return scripts;
}

export async function verifyRelease(root) {
  const release = JSON.parse(await readFile(path.join(root, 'build/release-manifest.json'), 'utf8'));
  if (release.schemaVersion !== 1) fail('Missing or unsupported release manifest.');
  const current = await assertSource(root, release.source.fingerprint);
  if (!same(current.files, release.source.files)) fail('Source inventory differs from the verified build.');
  await assertArtifacts(root, release.graphs);
  if (!same(await artifactSnapshot(root), release.artifacts)) fail('Built files changed after verification.');
  return release;
}
