// Browser test of the main path through the console, against the real server with throwaway data.
// Build the binary first (make build), then run: pnpm test:browser
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launchBrowser } from './browser.mjs';
import { startFakeGuacd } from './fake-guacd.mjs';
import { freePort, startServer } from './server.mjs';

const root = fileURLToPath(new URL('../..', import.meta.url));
const binary = process.env.SLIPRAIL_BIN ?? path.join(root, 'bin/sliprail');
const DESKTOP = { width: 1280, height: 900 };
const PHONE = { width: 390, height: 844 };
const shots = process.env.SCREENSHOT_DIR ?? tmpdir();

let url, dir, server, browser, guacd;
const pageErrors = [];

before(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'sliprail-browser-'));
  const [web, demo, native, desktop] = [await freePort(), await freePort(), await freePort(), await freePort()];
  guacd = await startFakeGuacd(desktop);
  url = `http://127.0.0.1:${web}`;
  server = await startServer(binary, ['serve', '--embedded-demo-sshd'], dir, url, {
    SLIPRAIL_DEMO_MODE: 'true',
    SLIPRAIL_DEMO_SSH_PORT: String(demo),
    SLIPRAIL_SSH_LISTEN_ADDR: `127.0.0.1:${native}`,
    SLIPRAIL_GUACD_ADDR: `127.0.0.1:${desktop}`,
  });
  browser = await launchBrowser();
});

after(async () => {
  await browser?.close();
  server?.kill();
  guacd?.close();
  if (dir) await rm(dir, { recursive: true, force: true });
});

/** Opens the console as one of the demo people. */
async function signIn(email, tab, viewport = DESKTOP) {
  const context = await browser.newContext({ viewport });
  context.setDefaultTimeout(10_000);
  const res = await context.request.post(`${url}/api/v1/auth/demo`, { data: { email: `${email}@acme.demo` }, headers: { Origin: url } });
  assert.ok(res.ok(), `sign in as ${email}: ${res.status()}`);
  const page = await context.newPage();
  page.on('pageerror', (err) => pageErrors.push(`${email}: ${err}`));
  await page.goto(`${url}/?tab=${tab}`);
  return page;
}

const get = async (page, route) => (await page.context().request.get(`${url}/api/v1/${route}`)).json();

/** Asks for access to the demo host as Alice, approves it as Bob, and opens a terminal. */
async function openTerminal(reason) {
  const alice = await signIn('alice.operator', 'targets');
  await alice.getByRole('row', { name: /syd-prod-bastion-01/ }).getByRole('button', { name: 'Request access' }).click();
  await alice.getByLabel('Ticket number').fill('CHG-2026-0777');
  await alice.getByLabel('Why do you need access?').fill(reason);
  await alice.getByRole('dialog').getByRole('button', { name: 'Request access' }).click();
  await alice.getByText('Request sent. An approver needs').waitFor();

  const bob = await signIn('bob.approver', 'requests');
  await bob.getByRole('row', { name: new RegExp(reason) }).getByRole('button', { name: 'Approve', exact: true }).click();
  const dialog = bob.getByRole('dialog');
  for (const fact of ['alice.operator@acme.demo', reason, 'CHG-2026-0777', '15 minutes', 'Tier 0']) {
    await dialog.getByText(fact).first().waitFor();
  }
  await dialog.getByRole('button', { name: 'Approve' }).click();
  await dialog.waitFor({ state: 'hidden' });

  await alice.goto(`${url}/?tab=requests`);
  await alice.getByRole('row', { name: new RegExp(reason) }).getByRole('button', { name: 'Open terminal' }).click();
  await alice.getByText('Recording', { exact: true }).waitFor();
  return { alice, bob };
}

const sessionFor = async (page, status) => {
  for (let tries = 0; tries < 50; tries++) {
    const found = (await get(page, 'sessions')).sessions.find((s) => s.status === status);
    if (found && (status === 'active' || found.recording_sha256)) return found;
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.fail(`no ${status} session`);
};

test('request, approve, connect, and leave', async () => {
  const { alice } = await openTerminal('Rotate the host keys');
  await alice.keyboard.type('whoamx');
  await alice.keyboard.press('Backspace');
  await alice.keyboard.type('i');
  await alice.keyboard.press('Enter');
  await alice.getByText('opsadmin', { exact: true }).or(alice.locator('.xterm-rows > div', { hasText: /^opsadmin\s*$/ })).first().waitFor();
  await alice.setViewportSize({ width: 1500, height: 1000 }); // the recording must follow the new size
  await alice.getByRole('button', { name: 'Overview' }).click();
  await alice.getByRole('dialog').getByText('End this session?').waitFor();
  await alice.getByRole('button', { name: 'Keep working' }).click();
  await alice.getByText('Recording', { exact: true }).waitFor();
  await alice.getByRole('button', { name: 'End session' }).click();
  await alice.getByRole('dialog').getByRole('button', { name: 'End session' }).click();

  const dave = await signIn('dave.auditor', 'sessions');
  const session = await sessionFor(dave, 'ended');
  const { commands } = await get(dave, `sessions/${session.id}/commands`);
  assert.deepEqual(commands.map((c) => c.command), ['whoami']);
  await dave.getByRole('button', { name: 'Play recording' }).first().click();
  await dave.getByText('whoami').first().waitFor();
  const cast = await (await dave.context().request.get(`${url}/api/v1/sessions/${session.id}/recording`)).text();
  const sizes = cast.split('\n').filter((line) => line.includes(',"r","')).map((line) => JSON.parse(line)[2]);
  assert.ok(sizes.length > 0, 'the recording does not have the new size');
  const slider = dave.getByLabel('Position in the recording');
  for (const key of ['End', 'Home', 'End', 'Home', 'End']) await slider.press(key); // faster than it can be drawn
  await dave.waitForFunction((rows) => document.querySelectorAll('.xterm-rows > div').length === rows, Number(sizes.at(-1).split('x')[1]));
  await dave.waitForTimeout(300);
  const screen = await dave.locator('.xterm-rows').innerText();
  assert.equal(screen.split('SLIPRAIL NOTICE').length - 1, 1, `the screen shows a recording more than once:\n${screen}`);
});

test('the kill switch ends a session and tells the operator why', async () => {
  const { alice } = await openTerminal('Check disk space');
  const carol = await signIn('carol.admin', 'sessions');
  await sessionFor(carol, 'active');
  await carol.getByRole('button', { name: 'End session' }).first().click();
  await carol.getByRole('dialog').getByRole('textbox').fill('Unexpected data export');
  await carol.getByRole('dialog').getByRole('button', { name: 'End session' }).click();
  await alice.getByText(/Unexpected data export/).first().waitFor();
  assert.equal((await sessionFor(carol, 'killed')).termination_reason, 'Unexpected data export');
});

test('a remote desktop is shown, recorded, and played back', async () => {
  const post = async (page, route, data) => {
    const res = await page.context().request.post(`${url}/api/v1/${route}`, { data, headers: { Origin: url } });
    assert.ok(res.ok(), `${route}: ${res.status()} ${await res.text()}`);
    return res.json();
  };
  const [alice, bob, carol] = await Promise.all([signIn('alice.operator', 'requests'), signIn('bob.approver', 'requests'), signIn('carol.admin', 'requests')]);
  const target = (await get(alice, 'targets')).targets.find((t) => t.protocol === 'rdp');
  const { request } = await post(alice, 'requests', { target_id: target.id, duration_minutes: 15, reason: 'Check the domain controller', ticket_ref: 'CHG-2026-0778' });
  await post(bob, `requests/${request.id}/approve`, { note: 'ok' });
  await post(carol, `requests/${request.id}/approve`, { note: 'ok' });

  /** The colour at a place on the desktop. */
  const colourAt = (page, x, y) =>
    page.evaluate(([px, py]) => [...document.querySelector('canvas').getContext('2d').getImageData(px, py, 1, 1).data].slice(0, 3), [x, y]);
  const waitForColour = async (page, x, y, want) => {
    let got;
    for (let tries = 0; tries < 60; tries++) {
      got = await colourAt(page, x, y);
      if (got.join() === want.join()) return;
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.fail(`at ${x},${y}: got ${got}, want ${want}`);
  };

  await alice.goto(`${url}/?tab=requests`);
  await alice.getByRole('row', { name: /Check the domain controller/ }).getByRole('button', { name: 'Open desktop' }).click();
  await alice.getByText('Recording', { exact: true }).waitFor();
  await waitForColour(alice, 10, 10, [0, 0, 200]);
  await waitForColour(alice, 150, 150, [0, 160, 0]);
  await waitForColour(alice, 530, 130, [200, 0, 0]);
  const desktop = alice.getByLabel(/^Remote desktop of/);
  const size = await desktop.boundingBox();
  assert.ok(Math.abs(size.width / size.height - 1024 / 768) < 0.01, `clicks would land beside the pointer: ${size.width} by ${size.height}`);
  await desktop.click({ position: { x: size.width / 4, y: size.height / 8 } });
  await waitForColour(alice, 720, 520, [250, 250, 0]);
  await alice.screenshot({ path: path.join(shots, 'desktop-live.png') });
  await alice.getByRole('button', { name: 'End session' }).click();
  await alice.getByRole('dialog').getByRole('button', { name: 'End session' }).click();

  const dave = await signIn('dave.auditor', 'sessions');
  let session;
  for (let tries = 0; tries < 50 && !session?.recording_sha256; tries++) {
    session = (await get(dave, 'sessions')).sessions.find((s) => s.protocol === 'rdp' && s.status === 'ended');
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(session?.recording_sha256, 'the recording was not sealed');
  await dave.goto(`${url}/?tab=sessions`);
  await dave.getByRole('row', { name: new RegExp(target.name) }).getByRole('button', { name: 'Play recording' }).click();
  await dave.getByLabel(/^Recording of the desktop/).waitFor();
  await waitForColour(dave, 150, 150, [0, 160, 0]);
  await waitForColour(dave, 720, 520, [0, 0, 200]); // the click comes five seconds later
  await dave.getByLabel('Playback speed').selectOption('16');
  await dave.getByRole('button', { name: 'Play', exact: true }).click();
  await waitForColour(dave, 720, 520, [250, 250, 0]);
  await waitForColour(dave, 260, 100, [255, 255, 255]); // the pointer, where the click was
  await dave.screenshot({ path: path.join(shots, 'desktop-playback.png') });
  await dave.getByLabel('Position in the recording').fill('0'); // and back again
  await waitForColour(dave, 720, 520, [0, 0, 200]);
});

test('a cluster token can be stored for one host only', async () => {
  const carol = await signIn('carol.admin', 'vault');
  await carol.getByRole('button', { name: 'Add credential' }).click();
  const form = carol.getByRole('dialog', { name: 'Add a credential' });
  await form.getByLabel('Name', { exact: true }).fill('payments-cluster');
  await form.getByLabel('Type').selectOption('kube_token');
  await form.getByLabel('Token').fill('eyJhbGciOi.test.token');
  await form.getByLabel('Use only for these hosts').fill('k8s.example.com.au:6443');
  await form.getByRole('button', { name: 'Add credential' }).click();
  const row = carol.getByRole('row', { name: /payments-cluster/ });
  await row.getByText('k8s.example.com.au:6443').waitFor();

  await row.getByRole('button', { name: 'Replace' }).click();
  const replace = carol.getByRole('dialog', { name: 'Replace payments-cluster' });
  assert.equal(await replace.getByLabel('Use only for these hosts').inputValue(), 'k8s.example.com.au:6443');
  await replace.getByLabel('Use only for these hosts').fill('k8s.example.com.au');
  await replace.getByLabel('New token').fill('eyJhbGciOi.second.token');
  await replace.getByRole('button', { name: 'Save' }).click();
  await row.getByText('k8s.example.com.au', { exact: true }).waitFor();
});

test('only the approvers that a target names can approve', async () => {
  const carol = await signIn('carol.admin', 'targets');
  await carol.getByRole('button', { name: 'More for syd-staging-app-02' }).click();
  await carol.getByRole('menuitem', { name: 'Edit' }).click();
  await carol.getByLabel(/Who can approve/).fill('carol.admin@acme.demo, group:Database Owners');
  await carol.getByRole('button', { name: 'Save changes' }).click();
  const names = 'carol.admin@acme.demo or the group Database Owners';
  await carol.getByRole('row', { name: /syd-staging-app-02/ }).getByText(`Approved by ${names}`).waitFor();

  const alice = await signIn('alice.operator', 'targets');
  await alice.getByRole('row', { name: /syd-staging-app-02/ }).getByRole('button', { name: 'Request access' }).click();
  const dialog = alice.getByRole('dialog');
  await dialog.getByText(`Ask ${names}.`).waitFor();
  await dialog.getByLabel('Why do you need access?').fill('Named approver check');
  await dialog.getByRole('button', { name: 'Request access' }).click();
  await alice.getByText('Request sent. An approver needs').waitFor();

  const bob = await signIn('bob.approver', 'requests');
  const seen = bob.getByRole('row', { name: /Named approver check/ });
  await seen.getByText(`Waiting for ${names}`).waitFor();
  assert.equal(await seen.getByRole('button').count(), 0, 'Bob is offered a decision that the server refuses');

  await carol.goto(`${url}/?tab=requests`);
  await carol.getByRole('row', { name: /Named approver check/ }).getByRole('button', { name: 'Approve', exact: true }).click();
  await carol.getByRole('dialog').getByRole('button', { name: 'Approve' }).click();
  await carol.getByRole('row', { name: /Named approver check/ }).getByText('Approved by carol.admin@acme.demo').waitFor();

  // The approval was for this host, so it ends when the target becomes another one.
  await carol.goto(`${url}/?tab=targets`);
  await carol.getByRole('button', { name: 'More for syd-staging-app-02' }).click();
  await carol.getByRole('menuitem', { name: 'Edit' }).click();
  await carol.getByLabel(/^Host/).first().fill('10.4.0.9');
  await carol.getByRole('button', { name: 'Save changes' }).click();
  await carol.getByText('so 1 approval has ended.').waitFor();
  await alice.goto(`${url}/?tab=requests`);
  await alice.getByRole('row', { name: /Named approver check/ }).getByText('Ended early: The target was changed (host)').waitFor();
});

test('an edit cannot undo the change of someone else', async () => {
  const carol = await signIn('carol.admin', 'targets');
  await carol.getByRole('button', { name: 'More for syd-staging-app-02' }).click();
  await carol.getByRole('menuitem', { name: 'Edit' }).click();
  await carol.getByLabel('Description').fill('Written from an old version');
  const { targets } = await get(carol, 'targets');
  const { id } = targets.find((t) => t.name === 'syd-staging-app-02');
  const paused = await carol.request.post(`${url}/api/v1/targets/${id}/maintenance`, { headers: { Origin: url }, data: { enabled: false, reason: 'Incident' } });
  assert.ok(paused.ok(), await paused.text());
  await carol.getByRole('button', { name: 'Save changes' }).click();
  await carol.getByText(/someone else has changed this target/i).waitFor();
  await carol.screenshot({ path: path.join(shots, 'edit-conflict.png') });
  const now = (await get(carol, 'targets')).targets.find((t) => t.id === id);
  assert.equal(now.enabled, false);
  assert.notEqual(now.description, 'Written from an old version');
  await carol.request.post(`${url}/api/v1/targets/${id}/maintenance`, { headers: { Origin: url }, data: { enabled: true } });
});

test('a search finds what is not on the screen', async () => {
  const dave = await signIn('dave.auditor', 'sessions');
  const like = (await get(dave, 'sessions?status=ended&protocol=ssh')).sessions[0];
  const db = new DatabaseSync(path.join(dir, 'sliprail.db'));
  const columns = db.prepare('PRAGMA table_info(pam_sessions)').all().map((c) => c.name);
  const row = db.prepare('SELECT * FROM pam_sessions WHERE id = ?').get(like.id);
  const insert = db.prepare(`INSERT INTO pam_sessions (${columns.join(', ')}) VALUES (${columns.map(() => '?').join(', ')})`);
  // As an earlier version left them: not encrypted. The key of another session would not open them.
  const recording = path.join(path.dirname(row.recording_path), 'old.cast');
  await writeFile(recording, '{"version":2,"width":80,"height":24}\n[0.1,"o","$ whoami\\r\\nops\\r\\n"]\n', { mode: 0o600 });
  db.exec('BEGIN');
  for (let i = 1; i <= 450; i++) {
    const started = new Date(Date.parse(like.started_at) - i * 3_600_000).toISOString();
    insert.run(...columns.map((c) => ({ ...row, id: `old-${i}`, recording_path: recording, recording_key: '', started_at: started, termination_reason: i === 450 ? 'The oldest one' : '' })[c]));
  }
  db.exec('COMMIT');
  db.close();

  await dave.reload();
  const rows = dave.getByRole('button', { name: 'Play recording' });
  await rows.first().waitFor();
  const before = await rows.count();
  assert.ok(before < 450, `${before} rows at once`);
  await dave.getByRole('button', { name: 'Show more' }).click();
  await dave.waitForFunction((n) => document.querySelectorAll('tbody tr').length > n, before);

  await dave.getByLabel('Filter sessions').fill('the oldest');
  await dave.getByText('The oldest one').waitFor();
  assert.equal(await rows.count(), 1);
  assert.equal(await dave.getByRole('button', { name: 'Show more' }).count(), 0);
  await dave.getByLabel('Filter sessions').fill('nobody at all');
  await dave.getByText('No sessions match.').waitFor();

  await dave.getByRole('tab', { name: 'Search recordings' }).click();
  await dave.getByLabel('Where to look').selectOption('output');
  await dave.getByLabel('Text on the screen').fill('whoami');
  await dave.getByRole('button', { name: 'Search', exact: true }).click();
  await dave.getByText(/^Searched the recordings back to/).waitFor();
  const hits = await dave.getByRole('listitem').count();
  await dave.screenshot({ path: path.join(shots, 'search.png') });
  await dave.getByRole('button', { name: 'Search older recordings' }).click();
  await dave.waitForFunction((n) => document.querySelectorAll('main li').length > n, hits);
});

test('no page breaks WCAG 2.2 AA', async () => {
  const axe = await readFile(new URL('../node_modules/axe-core/axe.min.js', import.meta.url), 'utf8');
  const click = (name) => (page) => page.getByRole('button', { name, exact: true }).first().click();
  const screens = [
    ...['overview', 'targets', 'requests', 'sessions', 'sessions&view=search', 'sessions&view=rules', 'vault', 'vault&view=certificates'].map((tab) => [tab]),
    ...['users', 'users&view=review', 'users&view=tokens', 'audit', 'audit&view=delivery', 'compliance', 'compliance&view=requirements&framework=asd-essentials', 'compliance&view=server'].map((tab) => [tab]),
    ['targets', click('Add target')],
    ['targets', click('Request access')],
    ['targets', click('More for syd-prod-bastion-01'), '[role="menu"]'], // it lies over the buttons below it until it closes
    ['vault', click('Add credential')],
    ['users', click('Add user')],
    ['users&view=tokens', click('Create token')],
    ['sessions&view=rules', click('Add rule')],
    ['sessions', click('Play recording')],
    ['overview', click('Freeze all access')],
    ['overview', (page) => page.keyboard.press('Control+k')],
  ];
  const context = (await signIn('carol.admin', 'overview')).context();
  const problems = [];
  const check = async (address, open, part = 'html') => {
    const page = await context.newPage();
    // WebKit on GitHub sometimes needs more than 10 seconds here. Until it is clear why, say what it waits for.
    const waiting = new Set();
    page.on('request', (r) => waiting.add(r));
    for (const done of ['requestfinished', 'requestfailed']) page.on(done, (r) => waiting.delete(r));
    const slow = setTimeout(() => console.log(`SLOW after 5 s: ${address}, waits for ${[...waiting].map((r) => r.url()).join(' ') || 'nothing'}`), 5000);
    await page.goto(address.startsWith('/') ? url + address : `${url}/?tab=${address}`, { timeout: 40_000 });
    clearTimeout(slow);
    await page.getByRole('heading', { level: 1 }).first().waitFor();
    if (open) await open(page);
    await page.waitForTimeout(400);
    await page.locator('h1').first().waitFor(); // a recording takes a moment to open
    await page.evaluate(axe);
    // The terminal draws its own text, and has its own mode for screen readers.
    const { violations } = await page.evaluate((include) =>
      window.axe.run({ include: [[include]], exclude: [['.xterm']] }, { runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] }),
      part,
    );
    for (const v of violations) problems.push(`${address}: ${v.id}, ${v.help}: ${v.nodes[0].html.slice(0, 160)}`);
    await page.close();
  };
  const atOnce = 4; // with more, a small computer needs longer for a page than the time limit
  for (let i = 0; i < screens.length; i += atOnce) await Promise.all(screens.slice(i, i + atOnce).map((s) => check(...s)));
  await check('/api/v1/compliance/export?format=html&days=30');
  assert.deepEqual(problems, []);
});

test('the evidence report can be made for either framework', async () => {
  const dave = await signIn('dave.auditor', 'compliance');
  await dave.getByText('The Essential Eight is being replaced.').waitFor();
  assert.match(await dave.locator('main').innerText(), /Maturity Level/);
  await dave.getByLabel('Framework').selectOption('ASD Essentials');
  await dave.getByText('This is not a result for ASD Essentials.').waitFor();
  assert.doesNotMatch(await dave.locator('section').first().innerText(), /Maturity Level|Essential Eight/);
  await dave.screenshot({ path: path.join(shots, 'asd-essentials.png'), fullPage: true });
  await dave.reload(); // the address keeps the choice
  await dave.getByText('This is not a result for ASD Essentials.').waitFor();
  const report = await dave.context().newPage();
  await report.goto(url + (await dave.getByRole('link', { name: 'Open report' }).getAttribute('href')));
  await report.getByRole('heading', { name: 'ASD Essentials: ISM controls for privileged access' }).waitFor();
  await report.screenshot({ path: path.join(shots, 'asd-report.png') });
  await dave.getByRole('tab', { name: 'Requirements' }).click();
  await dave.getByRole('heading', { name: 'ASD Essentials: ISM controls for privileged access' }).waitFor();
  await dave.screenshot({ path: path.join(shots, 'asd-requirements.png') });
});

test('every page fits on a phone', async () => {
  const tabs = ['overview', 'targets', 'requests', 'sessions', 'vault', 'users', 'audit', 'compliance'];
  await Promise.all(
    tabs.map(async (tab) => {
      const page = await signIn('carol.admin', tab, PHONE);
      await page.getByRole('heading', { level: 1 }).or(page.getByRole('heading', { level: 2 })).first().waitFor();
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      assert.ok(overflow <= 0, `${tab} is ${overflow}px too wide`);
    }),
  );
});

test('no page reported an error', () => assert.deepEqual(pageErrors, []));
