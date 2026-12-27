// Browser test of remote desktop with a real guacd and a real desktop. scripts/e2e-remote-desktop.sh sets them up and runs this.
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { chromium } from 'playwright-core';

const { SLIPRAIL_URL: url, SLIPRAIL_ADMIN, SLIPRAIL_ADMIN_PASSWORD, RDP_HOST, RDP_USER, RDP_PASSWORD, RDP_COLOUR, RDP_TYPED_FILE } = process.env;
const [RDP_PORT, RDP_UNTRUSTED_PORT] = [Number(process.env.RDP_PORT), Number(process.env.RDP_UNTRUSTED_PORT)];
const RDP_UNTRUSTED_HOST = process.env.RDP_UNTRUSTED_HOST ?? RDP_HOST;
const COLOUR = RDP_COLOUR.split(',').map(Number); // of the empty desktop
const shots = process.env.SCREENSHOT_DIR ?? tmpdir();
const password = randomBytes(12).toString('hex');
const pageErrors = [];

let browser, admin, operator, approver;

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function until(what, check, seconds = 20) {
  for (let tries = 0; tries < seconds * 5; tries++) {
    const found = await check();
    if (found) return found;
    await wait(200);
  }
  assert.fail(`never: ${what}`);
}

async function signIn(email, secret = password) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  context.setDefaultTimeout(15_000);
  const page = await context.newPage();
  page.on('pageerror', (err) => pageErrors.push(`${email}: ${err}`));
  await post(page, 'auth/login', { email, password: secret });
  await page.goto(url);
  return page;
}

async function post(page, route, data) {
  const res = await page.context().request.post(`${url}/api/v1/${route}`, { data, headers: { Origin: url } });
  assert.ok(res.ok(), `${route}: ${res.status()} ${await res.text()}`);
  return res.json();
}

const get = async (page, route) => (await page.context().request.get(`${url}/api/v1/${route}`)).json();

/** Adds a target with its own credential, asks for access as an operator, approves it as an approver, and opens the desktop in the console. */
async function openDesktop(name, { host = RDP_HOST, port = RDP_PORT, secret = RDP_PASSWORD } = {}) {
  const { credential } = await post(admin, 'credentials', { name, provider: 'local', kind: 'rdp_password', username: RDP_USER, password: secret, allowed_hosts: host });
  const { target } = await post(admin, 'targets', {
    name, protocol: 'rdp', environment: 'production', hostname: host, port, eam_tier: 1, credential_id: credential.id,
    require_approval: true, approvals_required: 1, require_ticket: false,
  });
  const { request } = await post(operator, 'requests', { target_id: target.id, duration_minutes: 15, reason: `Use ${name}` });
  await post(approver, `requests/${request.id}/approve`, { note: 'ok' });
  await operator.goto(`${url}/?tab=requests`);
  await operator.getByRole('row', { name: new RegExp(`Use ${name}`) }).getByRole('button', { name: 'Open desktop' }).click();
  return target;
}

/** What "Test the connection" says about a target. */
const checkOf = async (target) => (await post(admin, `targets/${target.id}/test-connection`, {})).result;

const sessionOf = async (target) => (await get(admin, 'sessions?limit=50')).sessions.find((s) => s.target_name === target.name);

/** The colour near the bottom right corner of each canvas on the page. The desktop can be in any of them. */
const corners = (page) =>
  page.evaluate(() =>
    [...document.querySelectorAll('canvas')]
      .filter((canvas) => canvas.width > 100 && canvas.height > 100)
      .map((canvas) => [canvas.width, canvas.height, ...canvas.getContext('2d').getImageData(canvas.width - 40, canvas.height - 40, 1, 1).data]),
  );

/** Whether the empty desktop is on the page. Pictures can be compressed, so nearly the right colour is enough. */
const showsDesktop = async (page) => (await corners(page)).some(([, , ...got]) => COLOUR.every((part, i) => Math.abs(part - got[i]) < 24));

async function endSession(target) {
  await operator.getByRole('button', { name: 'End session' }).click();
  await operator.getByRole('dialog').getByRole('button', { name: 'End session' }).click();
  return until('the recording is sealed', async () => {
    const found = await sessionOf(target);
    return found?.recording_sha256 && found;
  });
}

async function waitForDesktop(page, name) {
  try {
    await until('the desktop is shown', () => showsDesktop(page), 40);
  } catch (err) {
    await page.screenshot({ path: path.join(shots, `${name}-not-shown.png`) });
    console.log(`${name}: ${JSON.stringify(await corners(page))}, ${JSON.stringify((await page.locator('main').innerText()).slice(0, 400))}`);
    throw err;
  }
}

before(async () => {
  browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? 'chrome' });
  admin = await signIn(SLIPRAIL_ADMIN, SLIPRAIL_ADMIN_PASSWORD);
  for (const [name, role] of [['rosa', 'operator'], ['ravi', 'approver']]) {
    await post(admin, 'users', { display_name: name, email: `${name}@example.com.au`, role, password });
  }
  operator = await signIn('rosa@example.com.au');
  approver = await signIn('ravi@example.com.au');
});

after(() => browser?.close());

test('a real desktop opens, takes the keyboard, and can be played back', async () => {
  const target = await openDesktop('desktop-1');
  const check = await checkOf(target);
  assert.ok(check.ok && check.summary.startsWith('The host is ready: Network Level Authentication is on'), JSON.stringify(check));
  await waitForDesktop(operator, 'desktop-1');
  const desktop = operator.getByLabel(/^Remote desktop of/);
  await desktop.click({ position: { x: 200, y: 150 } }); // on the terminal window
  await wait(500);
  await operator.keyboard.type(`touch ${RDP_TYPED_FILE}\n`, { delay: 40 });
  await until('the keys arrive', () => stat(RDP_TYPED_FILE).then(() => true, () => false));
  await operator.screenshot({ path: path.join(shots, 'real-desktop-live.png') });
  const session = await endSession(target);
  assert.equal(session.status, 'ended');

  await admin.goto(`${url}/?tab=sessions`);
  await admin.getByRole('row', { name: new RegExp(target.name) }).getByRole('button', { name: 'Play recording' }).click();
  await admin.getByLabel(/^Recording of the desktop/).waitFor();
  await admin.getByLabel('Playback speed').selectOption('16');
  await admin.getByRole('button', { name: 'Play', exact: true }).click();
  await until('the recording shows the desktop', () => showsDesktop(admin));
  await wait(1500);
  await admin.screenshot({ path: path.join(shots, 'real-desktop-playback.png') });
});

test('an administrator can end an open desktop at once', async () => {
  const target = await openDesktop('desktop-2');
  await waitForDesktop(operator, 'desktop-2');
  const session = await sessionOf(target);
  const started = Date.now();
  await post(admin, `sessions/${session.id}/kill`, { reason: 'Wrong server' });
  await operator.getByText('Wrong server').first().waitFor();
  assert.ok(Date.now() - started < 5000, `it took ${Date.now() - started} ms`);
  await operator.screenshot({ path: path.join(shots, 'real-desktop-killed.png') });
  await until('it is marked as ended', async () => (await sessionOf(target)).status === 'killed');
});

for (const [name, options, says] of [
  ['password', { secret: 'not-the-password' }, 'The server did not accept the username or the password.'],
  ['certificate', { host: RDP_UNTRUSTED_HOST, port: RDP_UNTRUSTED_PORT }, 'The certificate of the server is not trusted, so the desktop was not opened.'],
  ['port', { port: 3999 }, 'The server did not accept the connection.'],
]) {
  test(`the wrong ${name} is refused, and the person reads why`, async () => {
    const target = await openDesktop(`wrong-${name}`, options);
    await operator.getByText(says).first().waitFor({ timeout: 30_000 });
    assert.ok(!(await showsDesktop(operator)), 'the desktop is shown');
    await operator.screenshot({ path: path.join(shots, `real-desktop-wrong-${name}.png`) });
    const session = await until('the session ends', async () => {
      const found = await sessionOf(target);
      return found && found.status !== 'active' && found;
    }, 5);
    assert.equal(session.status, 'failed');
    assert.ok(session.termination_reason.startsWith(says), session.termination_reason);
    const check = await checkOf(target);
    console.log(`the check of the wrong ${name}: ${check.ok}, ${check.summary}`);
    assert.equal(check.ok, name === 'password'); // the check does not send it
    if (name === 'certificate') assert.match(check.summary, /a certificate that it made itself/);
  });
}

test('an administrator can test a desktop in the console', async () => {
  await admin.goto(`${url}/?tab=targets`);
  for (const [name, says] of [['desktop-1', 'The host is ready'], ['wrong-certificate', 'a certificate that it made itself']]) {
    await admin.getByRole('row', { name: new RegExp(name) }).getByRole('button', { name: `More for ${name}` }).click();
    await admin.getByRole('menuitem', { name: 'Test the connection' }).click();
    await admin.getByText(says).first().waitFor();
    await admin.screenshot({ path: path.join(shots, `real-desktop-check-${name}.png`) });
  }
});

test('if guacd restarts, the person reads it, and can open the desktop again', { skip: !process.env.RDP_RESTART_GUACD }, async () => {
  const target = await openDesktop('desktop-3');
  await waitForDesktop(operator, 'desktop-3');
  execSync(process.env.RDP_RESTART_GUACD, { stdio: 'inherit' });
  await operator.getByText('Sliprail lost the connection to guacd').first().waitFor();
  await operator.screenshot({ path: path.join(shots, 'real-desktop-guacd-restarted.png') });
  await until('it is marked as failed', async () => (await sessionOf(target)).status === 'failed');
  await operator.goto(`${url}/?tab=requests`);
  await operator.getByRole('row', { name: /Use desktop-3/ }).getByRole('button', { name: 'Open desktop' }).click();
  await waitForDesktop(operator, 'desktop-3-again');
  await endSession(target); // guacd can read a recording while it writes it, and the script looks at them all after this
});

test('no page raised an error', () => assert.deepEqual(pageErrors, []));
