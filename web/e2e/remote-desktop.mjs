// Browser test of remote desktop with a real guacd and a real desktop. scripts/e2e-remote-desktop.sh sets them up and runs this.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { chromium } from 'playwright-core';

const { SLIPRAIL_URL: url, SLIPRAIL_ADMIN, SLIPRAIL_ADMIN_PASSWORD, RDP_HOST, RDP_USER, RDP_PASSWORD, RDP_COLOUR, RDP_TYPED_FILE } = process.env;
const [RDP_PORT, RDP_UNTRUSTED_PORT] = [Number(process.env.RDP_PORT), Number(process.env.RDP_UNTRUSTED_PORT)];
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
async function openDesktop(name, { port = RDP_PORT, secret = RDP_PASSWORD } = {}) {
  const { credential } = await post(admin, 'credentials', { name, provider: 'local', kind: 'rdp_password', username: RDP_USER, password: secret, allowed_hosts: RDP_HOST });
  const { target } = await post(admin, 'targets', {
    name, protocol: 'rdp', environment: 'production', hostname: RDP_HOST, port, eam_tier: 1, credential_id: credential.id,
    require_approval: true, approvals_required: 1, require_ticket: false,
  });
  const { request } = await post(operator, 'requests', { target_id: target.id, duration_minutes: 15, reason: `Use ${name}` });
  await post(approver, `requests/${request.id}/approve`, { note: 'ok' });
  await operator.goto(`${url}/?tab=requests`);
  await operator.getByRole('row', { name: new RegExp(`Use ${name}`) }).getByRole('button', { name: 'Open desktop' }).click();
  return target;
}

const sessionOf = async (target) => (await get(admin, 'sessions?limit=50')).sessions.find((s) => s.target_name === target.name);

/** Whether a place near the bottom right corner has the colour of the empty desktop. Pictures can be compressed, so nearly is enough. */
const showsDesktop = (page) =>
  page.evaluate((want) => {
    const canvas = document.querySelector('canvas');
    if (!canvas?.width) return false;
    const got = canvas.getContext('2d').getImageData(canvas.width - 40, canvas.height - 40, 1, 1).data;
    return want.every((part, i) => Math.abs(part - got[i]) < 24);
  }, COLOUR);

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
  await until('the desktop is shown', () => showsDesktop(operator), 40);
  const desktop = operator.getByLabel(/^Remote desktop of/);
  await desktop.click({ position: { x: 200, y: 150 } }); // on the terminal window
  await wait(500);
  await operator.keyboard.type(`touch ${RDP_TYPED_FILE}\n`, { delay: 40 });
  await until('the keys arrive', () => stat(RDP_TYPED_FILE).then(() => true, () => false));
  await operator.screenshot({ path: path.join(shots, 'real-desktop-live.png') });
  await operator.getByRole('button', { name: 'End session' }).click();
  await operator.getByRole('dialog').getByRole('button', { name: 'End session' }).click();

  const session = await until('the recording is sealed', async () => {
    const found = await sessionOf(target);
    return found?.recording_sha256 && found;
  });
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
  await until('the desktop is shown', () => showsDesktop(operator), 40);
  const session = await sessionOf(target);
  const started = Date.now();
  await post(admin, `sessions/${session.id}/kill`, { reason: 'Wrong server' });
  await operator.getByText('Wrong server').first().waitFor();
  assert.ok(Date.now() - started < 5000, `it took ${Date.now() - started} ms`);
  await operator.screenshot({ path: path.join(shots, 'real-desktop-killed.png') });
  await until('it is marked as ended', async () => (await sessionOf(target)).status === 'killed');
});

for (const [name, options] of [
  ['a wrong password', { secret: 'not-the-password' }],
  ['a certificate that nobody vouches for', { port: RDP_UNTRUSTED_PORT }],
]) {
  test(`${name} is refused`, async () => {
    const target = await openDesktop(`refused-${options.port ?? 'password'}`, options);
    const starting = operator.getByText('Starting the desktop');
    await starting.waitFor();
    await starting.waitFor({ state: 'hidden', timeout: 40_000 });
    await until('the session ends', async () => (await sessionOf(target))?.status !== 'active', 40);
    assert.ok(!(await showsDesktop(operator)), 'the desktop is shown');
    await wait(1000);
    const file = `real-desktop-${options.port ? 'certificate' : 'password'}.png`;
    await operator.screenshot({ path: path.join(shots, file) });
    const text = await operator.locator('body').innerText();
    console.log(`${name}, what the person sees: ${text.split('\n').filter((line) => /desktop|sign|certif|guacd|session|connect/i.test(line)).slice(0, 12).join(' | ')}`);
  });
}

test('no page raised an error', () => assert.deepEqual(pageErrors, []));
