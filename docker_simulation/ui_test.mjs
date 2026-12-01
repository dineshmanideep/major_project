// Browser test of the dashboard with real mouse input (headless Chrome, Node >= 22).
// Start a fresh default simulation first:
//   docker compose down -v && docker compose up -d --build && sleep 15 && node ui_test.mjs
import {spawn, execFileSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const OUT = process.argv[2] || fs.mkdtempSync(path.join(os.tmpdir(), 'mp1-ui-'));
fs.mkdirSync(OUT, {recursive: true});
const PORT = 9333, MOTOR = 'factory/line3/motor';
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'mp1-chrome-'));
const chrome = spawn(process.env.CHROME || 'google-chrome-stable', ['--headless=new', `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${profile}`, '--window-size=1400,1000', '--no-first-run', 'about:blank'], {stdio: 'ignore'});
const TOKEN = process.env.MP1_TOKEN || execFileSync('docker',
  ['compose', 'exec', '-T', 'dashboard', 'python', '-m', 'sim.token', '--raw'],
  {cwd: path.dirname(new URL(import.meta.url).pathname)}).toString().trim();
const sleep = ms => new Promise(r => setTimeout(r, ms));
let ws, id = 0, fails = 0, passes = 0;
const pending = new Map(), errors = [];
const send = (method, params = {}) => new Promise((res, rej) => { const i = ++id; pending.set(i, {res, rej}); ws.send(JSON.stringify({id: i, method, params})); });
const ev = async e => { const r = await send('Runtime.evaluate', {expression: e, returnByValue: true, awaitPromise: true}); if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + ' ' + e); return r.result.value; };
const check = (n, ok, d = '') => { console.log((ok ? 'PASS ' : 'FAIL ') + n + (ok ? '' : '  ' + String(d).slice(0, 300))); ok ? passes++ : fails++; };
const waitFor = async (expr, ms = 20000) => { const end = Date.now() + ms; while (Date.now() < end) { try { if (await ev(expr)) return true; } catch { /* retry */ } await sleep(300); } return false; };
async function click(selector) {
  const p = await ev(`(()=>{const el=document.querySelector(${JSON.stringify(selector)}); if(!el) return null; el.scrollIntoView({block:'center',inline:'center'}); const r=(el.querySelector('circle')||el).getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2}})()`);
  if (!p) { check('element exists: ' + selector, false); return; }
  for (const type of ['mousePressed', 'mouseReleased']) await send('Input.dispatchMouseEvent', {type, x: p.x, y: p.y, button: 'left', clickCount: 1});
  await sleep(250);
}
const shot = async name => { await ev('scrollTo(0,0)'); const r = await send('Page.captureScreenshot', {format: 'png'}); fs.writeFileSync(path.join(OUT, name + '.png'), Buffer.from(r.data, 'base64')); };
const choose = (sel, v) => ev(`(()=>{const e=document.querySelector('${sel}'); e.value=${JSON.stringify(v)}; e.dispatchEvent(new Event('change',{bubbles:true})); e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
const text = sel => ev(`document.querySelector('${sel}').innerText`);

try {
  let target;
  for (let i = 0; i < 50 && !target; i++) { await sleep(300); try { target = (await (await fetch(`http://127.0.0.1:${PORT}/json`)).json()).find(t => t.type === 'page'); } catch { /* chrome starting */ } }
  ws = new WebSocket(target.webSocketDebuggerUrl); await new Promise(r => ws.onopen = r);
  ws.onmessage = m => {
    const d = JSON.parse(m.data);
    if (d.id) { const p = pending.get(d.id); pending.delete(d.id); d.error ? p.rej(new Error(d.error.message)) : p.res(d.result); }
    else if (d.method === 'Runtime.exceptionThrown') errors.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
    else if (d.method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(d.params.type)) errors.push(d.params.args.map(a => a.value || a.description).join(' '));
    else if (d.method === 'Log.entryAdded' && d.params.entry.level === 'error') errors.push(d.params.entry.text + ' ' + (d.params.entry.url || ''));
  };
  for (const m of ['Runtime.enable', 'Page.enable', 'Log.enable']) await send(m);
  await send('Page.navigate', {url: 'http://localhost:8000/'});
  check('login page without a token', await waitFor(`document.body.innerText.includes('Operator login')`));
  errors.length = 0;                       // the 401 of the login page is expected
  await send('Page.navigate', {url: `http://localhost:8000/?token=${TOKEN}`});
  check('token is removed from the address', await waitFor(`location.search === '' && !!document.querySelector('#branchCards')`));
  check('goes live', await waitFor(`document.querySelector('#live').classList.contains('on') && document.querySelectorAll('#branchCards .card').length===2`));
  await sleep(6000); await shot('1-overview');

  // tree: revoke and step through
  await click('[data-tab=tree]'); check('tree drawn', await waitFor(`document.querySelectorAll('#treeSvg g.node').length===5`));
  await choose('#treeBranch', MOTOR); await sleep(1500);
  const vendorNode = await ev(`[...document.querySelectorAll('#treeSvg g.node')].find(g=>g.textContent.includes('vendor'))?.dataset.node`);
  await click(`#treeSvg g[data-node="${vendorNode}"]`);
  check('node info with revoke button', await waitFor(`!!document.querySelector('#nodeInfo [data-revoke=vendor]')`), await text('#nodeInfo'));
  await click('#nodeInfo [data-revoke=vendor]');
  check('step view opens', await waitFor(`!document.querySelector('#stepRow').hidden && document.querySelector('#treeText').innerText.startsWith('Step 1')`), await text('#treeText'));
  await click('[data-step="3"]'); check('step 3 arrows', await waitFor(`document.querySelectorAll('#treeSvg path.wrapline').length===1 && !document.querySelector('#pkgCard').hidden`));
  await shot('2-step3');
  await click('[data-step="4"]'); check('step 4 members updated', await waitFor(`document.querySelectorAll('#treeSvg g.node.applied').length===2`), await text('#treeText'));
  await click('[data-act=play]'); check('play runs to step 4', await waitFor(`document.querySelector('#treeText').innerText.startsWith('Step 4')`, 15000));
  await ev(`document.querySelector('#joinName').value='vendor'`); await click('[data-act=join]');
  check('re-add from form', await waitFor(`document.querySelector('#treeText').innerText.includes('vendor is joining')`), await text('#treeText'));
  await ev(`document.querySelector('#joinName').value='historian'`); await click('[data-act=join]');
  check('add new device from form', await waitFor(`document.querySelector('#treeText').innerText.includes('historian is joining')`), await text('#treeText'));
  await choose('#treeOp', 'live'); check('live view shows 4 members', await waitFor(`document.querySelector('#treeText').innerText.includes('4 members')`), await text('#treeText'));

  // devices
  await click('[data-tab=devices]'); check('device table', await waitFor(`document.querySelectorAll('#devTable tr.pick').length===6`), await text('#devTable'));
  await click('#devTable tr[data-device=motor-01]');
  check('device detail with keys', await waitFor(`document.querySelector('#devDetail').innerText.includes('Held fingerprint') && document.querySelectorAll('#devDetail .steps div.done').length===6`), await text('#devDetail'));
  await click('#devDetail [data-cmd=offline]'); check('offline from UI', await waitFor(`document.querySelector('#devDetail h2').innerText.includes('offline')`), await text('#devDetail h2'));
  await click('#devDetail [data-cmd=online]'); check('online from UI', await waitFor(`document.querySelector('#devDetail h2').innerText.includes('active')`), await text('#devDetail h2'));
  await click('#devTable tr[data-device=historian]'); await click('#devDetail [data-revoke=historian]');
  check('revoke from device panel', await waitFor(`document.querySelector('#devDetail h2').innerText.includes('revoked')`), await text('#devDetail h2'));
  await click(`#devDetail [data-add=historian][data-branch="${MOTOR}"]`);
  check('re-add from device panel', await waitFor(`document.querySelector('#devDetail h2').innerText.includes('active')`), await text('#devDetail h2'));
  await shot('3-device');
  await choose('#devSearch', 'hist'); check('search filters', await waitFor(`document.querySelectorAll('#devTable tr.pick').length===1`)); await choose('#devSearch', '');
  await choose('#devFilter', 'revoked'); await sleep(500); check('state filter', await ev(`document.querySelectorAll('#devTable tr.pick').length===0`)); await choose('#devFilter', '');

  // insider attacks and refresh
  await click('#devTable tr[data-device=vendor]'); await waitFor(`document.querySelector('#devDetail h2').innerText.includes('vendor')`);
  await click('#devDetail [data-cmd=attack_forge_rekey]');
  check('insider forged rekey is reported rejected', await waitFor(`document.querySelector('#banner').innerText.includes('rejected a rekey message')`), await text('#banner'));
  await click('#devDetail [data-cmd=attack_impersonate]');
  check('insider impersonation is reported', await waitFor(`document.querySelector('#banner').innerText.includes('impersonate')`), await text('#banner'));
  await shot('4-insider');
  await click('[data-tab=tree]'); await choose('#treeBranch', MOTOR); await sleep(800); await click('[data-act=refresh]');
  check('refresh from UI', await waitFor(`document.querySelector('#treeText').innerText.startsWith('Step 1: every key')`), await text('#treeText'));
  await click('[data-step="3"]'); check('refresh step 3 explains private delivery', await waitFor(`document.querySelector('#treeText').innerText.includes('nothing is broadcast')`), await text('#treeText'));
  await click('[data-step="4"]'); check('refresh reaches all members', await waitFor(`document.querySelectorAll('#treeSvg g.node.applied').length>=4 && !document.querySelector('#treeSvg g.node.pending')`), await text('#treeText'));
  await shot('5-refresh');

  // network and attacks
  await click('[data-tab=network]'); await waitFor(`document.querySelector('#atkTopic').options.length>1`);
  await sleep(3500); await click('[data-attack=tamper]'); check('attack from UI', await waitFor(`document.querySelector('#toast').innerText.includes('tamper')`), await text('#toast'));
  check('rejection table', await waitFor(`document.querySelector('#rejects').innerText.includes('bad_signature')`), await text('#rejects'));
  await choose('#netTarget', 'oven-01'); await choose('#netDelay', '200'); await click('[data-act=netApply]');
  check('netem from UI', await waitFor(`document.querySelector('#netState').innerText.includes('delay 200 ms')`), await text('#netState'));
  await click('[data-act=netClear]'); check('netem clear', await waitFor(`document.querySelector('#netState').innerText.includes('none')`));

  await click('[data-attack=fake_command]'); check('fake command reported ignored', await waitFor(`document.querySelector('#banner').innerText.includes('ignored a command')`), await text('#banner'));
  await click('[data-attack=fake_event]'); check('forged event counted', await waitFor(`[...document.querySelectorAll('#kpi div')].some(d=>d.querySelector('span').textContent==='forged events dropped' && Number(d.querySelector('b').textContent)>0)`), await text('#kpi'));

  // messages
  await click('[data-tab=messages]'); await sleep(5000);
  check('wire table has plaintext sample', await waitFor(`document.querySelector('#wire').innerText.includes('"ts"')`), await text('#wire'));
  check('flow canvas painted', await ev(`(()=>{const c=document.querySelector('#flow');return c.width>100 && c.getContext('2d').getImageData(0,0,c.width,c.height).data.some(v=>v>0)})()`));
  await shot('6-messages');

  // charts
  await click('[data-tab=charts]'); await sleep(1000); await choose('#expCount', '3'); await choose('#expBranch', MOTOR); await click('[data-act=expStart]');
  check('experiment from UI', await waitFor(`document.querySelector('#expStatus').innerText.includes('finished 3 of 3')`, 40000), await text('#expStatus'));
  await click('[data-act=scaling]'); check('scaling table', await waitFor(`document.querySelector('#scaleTable').innerText.includes('1024')`, 60000));
  await sleep(1500); await shot('7-charts');

  // overview row, reset
  await click('[data-tab=overview]'); await sleep(1200);
  check('overview shows the refresh', (await text('#rekeys')).includes('refreshed'));
  await click('#rekeys tr.pick'); check('change row opens tree', await waitFor(`!document.querySelector('#tab-tree').hidden && !document.querySelector('#stepRow').hidden`));
  await ev('scrollTo(0,0)'); await click('#resetBtn'); check('reset asks to confirm', (await text('#resetBtn')).includes('confirm'));
  await click('#resetBtn'); await sleep(4000); await click('[data-tab=devices]');
  check('reset: 5 devices again', await waitFor(`document.querySelectorAll('#devTable tr.pick').length===5 && [...document.querySelectorAll('#devTable .tag')].every(t=>t.innerText==='active')`, 30000), await text('#devTable'));

  // rate limits
  await click('[data-tab=limits]');
  check('limit forms appear', await waitFor(`document.querySelectorAll('#msgForm input').length===20 && document.querySelectorAll('#apiForms input').length===10 && document.getElementById('m|onboarding-hello|size').value==='4096'`), await text('#msgForm'));
  check('broker limits and statistics', await waitFor(`document.querySelector('#brokerLimits').innerText.includes('524,288') && /clients connected\\s+\\d/.test(document.querySelector('#brokerStats').innerText)`), (await text('#brokerLimits')) + await text('#brokerStats'));
  const num = id => `Number(document.getElementById('${id}').textContent.replace(/,/g,''))`;
  const result = word => `document.querySelector('#atkResults').innerText.includes(${JSON.stringify(word)})`;
  await choose('#floodDevice', 'gateway'); await click('[data-flood=flood]');
  check('flood shows capped messages', await waitFor(num('c|onboarding-hello|total_rate') + '>1000', 40000), await text('#msgForm'));
  check('flood result listed', await waitFor(result('forged onboarding-hello'), 40000), await text('#atkResults'));
  check('top bar counts drops', await ev(`[...document.querySelectorAll('#kpi div')].some(d=>d.innerText.includes('rate-limited') && Number(d.querySelector('b').textContent)>1000)`), await text('#kpi'));
  await shot('8-limits-flood');
  // typing is not overwritten by the live refresh; Apply sends only what changed
  const box = '[id="m|resync-request|device_burst"]';
  await ev(`document.querySelector('${box}').focus()`); await ev(`document.querySelector('${box}').value=''`);
  await send('Input.insertText', {text: '3'}); await ev(`document.querySelector('${box}').blur()`); await sleep(2500);
  check('edited value is kept while the page refreshes', await ev(`document.querySelector('${box}').value==='3'`), await ev(`document.querySelector('${box}').value`));
  await click('[data-act=msgApply]'); await sleep(2000);
  const applied = () => ev(`fetch('/api/limits').then(r=>r.json()).then(l=>[l.controller.messages.enabled,l.controller.messages.settings['resync-request'].device_burst])`);
  check('changed limit reaches the controller', JSON.stringify(await applied()) === '[true,3]', JSON.stringify(await applied()));
  await choose('#spamDevice', 'vendor'); await click('[data-act=spam]');
  check('spamming device is limited', await waitFor(num('c|resync-request|device_rate') + '>=35'), await text('#msgForm'));
  await click('#msgOn'); await click('[data-act=msgApply]');
  check('limits switched off', await waitFor(`document.querySelector('#msgState').innerText.includes('OFF')`), await text('#msgState'));
  await click('[data-act=limRestore]');
  check('defaults restored', await waitFor(`document.querySelector('#msgState').innerText.includes('protecting') && document.querySelector('${box}').value==='10'`), await ev(`document.querySelector('${box}').value`));
  await click('[data-act=limCounters]'); check('counts cleared', await waitFor(num('c|onboarding-hello|total_rate') + '===0'));
  for (const [button, word] of [['controller_oversized', '100000 bytes'], ['token_guess', 'wrong tokens'], ['api_burst', 'requests to the controller API'], ['broker_oversized', 'no, dropped'], ['broker_connections', 'accepted']]) {
    await click(`[data-flood=${button}]`);
    check(`button ${button}`, await waitFor(result(word), 60000), await text('#atkResults'));
    await waitFor(`!document.querySelector('#atkResults').innerText.includes('running:')`, 30000);
  }
  check('API refusals counted', await waitFor(num('n|controller|too_many_requests') + '>0'));
  await ev(`document.getElementById('a|dashboard|rate').focus()`);
  await choose('[id="a|dashboard|rate"]', '1'); await click('[data-api=dashboard]');
  check('too low dashboard limit is refused', await waitFor(`document.querySelector('#toast').innerText.includes('rate must be')`), await text('#toast'));
  await sleep(500); for (let i = errors.length - 1; i >= 0; i--) if (errors[i].includes('400') && errors[i].includes('/api/limits')) errors.splice(i, 1);   // that refusal is expected
  await click('[data-act=limRestore]'); await sleep(1500);
  for (const [action, count] of [['refresh', '0'], ['restart', '20000']]) {
    await choose('#testAction', action); await sleep(500); if (action === 'restart') await choose('#testDevice', 'vendor');
    await choose('#testCount', count); await click('[data-act=testRun]');
    check(`effect test ${action}`, await waitFor(`(()=>{const r=document.querySelector('#testResults tr:nth-child(2)'); return !!r && r.innerText.includes('${action}') && r.innerText.includes(' ms')})()`, 60000), await text('#testResults'));
    await waitFor(`!document.querySelector('#atkResults').innerText.includes('running:')`, 60000);
  }
  check('traffic charts painted', await ev(`['cLim','cBroker'].every(i=>{const c=document.getElementById(i); return c.width>100 && c.getContext('2d').getImageData(0,0,c.width,c.height).data.some(v=>v>0)})`));
  await shot('9-limits');

  // phone width, dark theme
  await send('Emulation.setDeviceMetricsOverride', {width: 400, height: 850, deviceScaleFactor: 1, mobile: false});
  await send('Emulation.setEmulatedMedia', {features: [{name: 'prefers-color-scheme', value: 'dark'}]});
  for (const t of ['overview', 'tree', 'devices', 'messages', 'charts', 'network', 'limits']) { await click(`[data-tab=${t}]`); await sleep(700); check(`narrow ${t}: no page overflow`, await ev('document.documentElement.scrollWidth<=401'), await ev('document.documentElement.scrollWidth')); }
  check('no JavaScript errors', errors.length === 0, errors.join(' | '));
} catch (e) { check('script', false, e.stack); }
console.log(`${passes} passed, ${fails} failed. Screenshots: ${OUT}`);
chrome.kill(); process.exit(fails ? 1 : 0);
