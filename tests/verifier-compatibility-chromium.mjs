// Real Chromium/React form acceptance, no browser package dependency.
// Run while tests/verifier-compatibility-browser.ts is serving the isolated
// fixture app. CDP drives file inputs and clicks; no verifier responses mocked.
import { spawn } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import assert from 'node:assert/strict';

const browser = spawn(process.env.CHROMIUM || '/repl/tools/bin/chromium', [
  '--headless', '--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu',
  '--remote-debugging-pipe', '--no-first-run', '--no-default-browser-check',
], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
let id = 0, buffer = '';
const pending = new Map();
browser.stdio[4].on('data', chunk => {
  buffer += chunk.toString();
  let end;
  while ((end = buffer.indexOf('\0')) >= 0) {
    const response = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    const waiter = pending.get(response.id);
    if (waiter) {
      pending.delete(response.id);
      response.error ? waiter.reject(new Error(JSON.stringify(response.error))) : waiter.resolve(response.result);
    }
  }
});
async function cdp(method, params = {}, sessionId) {
  const requestId = ++id;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { pending.delete(requestId); reject(new Error(`CDP timeout: ${method}`)); }, 20000);
    pending.set(requestId, { resolve: v => { clearTimeout(timer); resolve(v); },
      reject: e => { clearTimeout(timer); reject(e); } });
    browser.stdio[3].write(JSON.stringify({ id: requestId, method, params, ...(sessionId ? { sessionId } : {}) }) + '\0');
  });
}
const results = [];
try {
  const { targetId } = await cdp('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp('Target.attachToTarget', { targetId, flatten: true });
  const evaluate = async expression => {
    const out = await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
    if (out.exceptionDetails) throw new Error(JSON.stringify(out.exceptionDetails));
    return out.result.value;
  };
  const wait = async expression => {
    for (let i = 0; i < 150; i++) {
      const value = await evaluate(expression);
      if (value) return value;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    throw new Error(`UI wait failed: ${expression}\n${await evaluate('document.body.innerText')}`);
  };
  const base = process.env.VERIFIER_TEST_URL || 'http://127.0.0.1:5000';
  const open = async () => {
    await cdp('Page.navigate', { url: base + '/verify' }, sessionId);
    await wait("!!document.getElementById('verify-file')");
  };
  const upload = async (url, input = 'verify-file', transform = '') => {
    await evaluate(`(async()=>{
      let text = await (await fetch(${JSON.stringify(url)})).text();
      ${transform}
      const transfer = new DataTransfer();
      transfer.items.add(new File([text], 'synthetic.json', {type:'application/json'}));
      const input=document.getElementById(${JSON.stringify(input)});
      input.files=transfer.files; input.dispatchEvent(new Event('change',{bubbles:true}));
    })()`);
    await wait(`document.getElementById('verify-json').value.length > 0 && !document.querySelector('button[type=submit]').disabled`);
  };
  const submit = async () => {
    await evaluate("document.querySelector('button[type=submit]').click()");
    await wait("!!document.querySelector('#verify-result-title') && !document.querySelector('button[type=submit]').disabled");
  };
  const counterproof = process.env.VERIFIER_FIXTURE_SET === 'verifier-1.1.54';
  const cases = counterproof ? [
    ['signed', 'INTACT', 'SIGNED BY'],
    ['signed-form5', 'INTACT', 'SIGNED BY'],
    ['altered-qualification', 'INTACT', 'SIGNATURE INVALID'],
    ['downgraded', 'INTACT', 'DIVERGENCE'],
    ['legacy-injection', 'INTACT', 'DIVERGENCE'],
    ['tollbooth-2026-11-25', 'INTACT', 'SIGNED BY 9b79936f'],
    ['tollbooth-authority-2026-11-21', 'INTACT', 'SIGNED BY 9b79936f'],
  ] : [
    ['unsigned', 'INTACT', 'NOT SIGNED'],
    ['signed', 'INTACT', 'SIGNED BY'],
    ['altered', 'ALTERED', 'SIGNATURE INVALID'],
    ['rehashed', 'INTACT', 'SIGNATURE INVALID'],
    ['unknown', 'UNREADABLE', 'UNREADABLE'],
    ['tollbooth-2026-11-25', 'INTACT', 'SIGNED BY 9b79936f'],
    ['tollbooth-authority-2026-11-21', 'INTACT', 'SIGNED BY 9b79936f'],
  ];
  const output = `generated-artifacts/${counterproof ? 'counterproof154' : 'verifier152'}-browser`;
  await mkdir(output, { recursive: true });
  for (const [name, integrity, authenticity] of cases) {
    await open();
    await upload(name.startsWith('tollbooth') ? `/${name}.json` : `/synthetic-fixtures/${name}.json`);
    await submit();
    const actual = await evaluate(`({
      integrity:document.querySelector('[aria-labelledby="verify-result-title"] .verify-verdict').textContent.trim(),
      authenticity:document.querySelector('[aria-labelledby="verify-authenticity-title"] .verify-verdict').textContent.trim(),
      catalog:document.querySelector('[aria-labelledby="verify-result-title"]').textContent
    })`);
    assert.equal(actual.integrity, integrity, name);
    assert.ok(actual.authenticity.startsWith(authenticity), `${name}: ${actual.authenticity}`);
    assert.match(actual.catalog, /3b9342375f1c/);
    results.push({ name, integrity: actual.integrity, authenticity: actual.authenticity });
    console.log(JSON.stringify(results.at(-1)));
    await evaluate("document.querySelector('#verify-result-title').scrollIntoView()");
    const screenshot = await cdp('Page.captureScreenshot', { format: 'jpeg', quality: 70 }, sessionId);
    await writeFile(`${output}/${name}.jpg`, Buffer.from(screenshot.data, 'base64'));
  }
  if (counterproof) {
    await open();
    await evaluate(`(async()=>{
      const text=await (await fetch('/synthetic-fixtures/verification-receipt.json')).text();
      const transfer=new DataTransfer();
      transfer.items.add(new File([text],'verification-receipt.json',{type:'application/json'}));
      const input=document.getElementById('regression-receipt');
      input.files=transfer.files;input.dispatchEvent(new Event('change',{bubbles:true}));
    })()`);
    await wait("document.querySelector('[aria-labelledby=release-evidence-title]').innerText.includes('MATCH: Identical to the published v1.1.54 receipt.')");
    results.push({name:'official-release-receipt',result:'MATCH'});
    console.log('Official 1.1.54 release receipt: MATCH through browser file upload.');
    await cdp('Page.navigate', { url: base + '/' }, sessionId);
    await wait("!!document.querySelector('#counterproof-title')");
    const home = await evaluate("document.body.innerText");
    assert.match(home, /COUNTERPROOF EQE-1/);
    assert.match(home, /2026\.11\.30\.1/);
    assert.match(home, /6003586755a7baf695480f270a46b9b8a4a471c4f6962323a43782c575d70525/);
    assert.match(home, /provenance is unavailable/);
    const links = await evaluate("Array.from(document.querySelectorAll('a')).map(a=>a.href)");
    assert.ok(links.includes('https://github.com/LHMisme420/mcp-authscan/releases/tag/v1.1.54'));
    assert.ok(links.includes('https://github.com/LHMisme420/mcp-authscan/releases/download/v1.1.54/verification-receipt.json'));
    results.push({name:'counterproof-home-release-links',result:'PASS'});
    console.log('Home: COUNTERPROOF release metadata, limitations and official links present.');
  }
  if (!counterproof) {
  await open();
  await upload('/synthetic-fixtures/unsigned.json');
  await upload('/synthetic-fixtures/unsigned.json', 'verify-second-file',
    'const data=JSON.parse(text); data.probes.reverse(); text=JSON.stringify(data);');
  await submit();
  await wait("!!document.querySelector('#verify-comparison-title')");
  let comparison = await evaluate("document.querySelector('[aria-labelledby=verify-comparison-title]').innerText");
  assert.match(comparison, /graded content is identical/);
  console.log('Three DESC-0 rows, reordered: graded content is identical.');
  await upload('/synthetic-fixtures/unsigned.json', 'verify-second-file',
    'const data=JSON.parse(text); data.probes.push({...data.probes[0]}); text=JSON.stringify(data);');
  await submit();
  await wait("!!document.querySelector('#verify-comparison-title')");
  comparison = await evaluate("document.querySelector('[aria-labelledby=verify-comparison-title]').innerText");
  assert.match(comparison, /ambiguous/);
  console.log('Duplicate identical DESC-0 instance: comparison explicitly refused as ambiguous.');
  }
  await writeFile(`${output}/results.json`, JSON.stringify(results, null, 2));
  console.log(`BROWSER ACCEPTANCE: ${counterproof ? results.length : 9} passed, 0 failed.`);
} finally {
  browser.kill('SIGKILL');
}
