// Browser test of the first steps on a new server that is not in demo mode, as docs/deployment.md describes them.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { launchBrowser } from './browser.mjs';
import { freePort, startServer } from './server.mjs';

const root = fileURLToPath(new URL('../..', import.meta.url));
const binary = process.env.SLIPRAIL_BIN ?? path.join(root, 'bin/sliprail');
const shots = process.env.SCREENSHOT_DIR ?? tmpdir();
const password = randomBytes(12).toString('hex');
const targetPassword = randomBytes(12).toString('hex');

let url, dir, env, server, host, hostPort, browser, admin, olga, adam;
const pageErrors = [];

before(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'sliprail-new-'));
  hostPort = await freePort();
  url = `http://127.0.0.1:${await freePort()}`;
  host = spawn(binary, ['demo-sshd', '--listen', `127.0.0.1:${hostPort}`, '--hostname', 'syd-app-01', '--user', 'ops'], {
    cwd: dir,
    env: { PATH: process.env.PATH, SLIPRAIL_DEMO_SSH_PASSWORD: targetPassword },
    stdio: 'ignore',
  });
  env = {
    SLIPRAIL_AUTH_MODE: 'local',
    SLIPRAIL_DEMO_MODE: 'false',
    SLIPRAIL_SSH_STRICT_HOST_KEY: 'true',
    SLIPRAIL_VAULT_KEY: randomBytes(32).toString('base64'),
    SLIPRAIL_AUDIT_HMAC_KEY: randomBytes(32).toString('base64'),
  };
  server = await startServer(binary, ['serve'], dir, url, env);
  execFileSync(binary, ['recover-admin', '--email', 'admin@example.com.au'], {
    cwd: dir,
    env: { PATH: process.env.PATH, SLIPRAIL_BASE_URL: url, SLIPRAIL_DB_PATH: path.join(dir, 'sliprail.db'), SLIPRAIL_RECORDINGS_DIR: path.join(dir, 'recordings'), SLIPRAIL_RECOVERY_PASSWORD: password, ...env },
  });
  browser = await launchBrowser();
});

after(async () => {
  await browser?.close();
  server?.kill();
  host?.kill();
  if (dir) await rm(dir, { recursive: true, force: true });
});

async function signIn(email) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  context.setDefaultTimeout(15_000);
  const page = await context.newPage();
  page.on('pageerror', (err) => pageErrors.push(`${email}: ${err}`));
  await page.goto(url);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByRole('heading', { level: 1, name: 'Overview' }).waitFor();
  return page;
}

const show = (page, tab) => page.goto(`${url}/?tab=${tab}`);
const shot = (page, name) => page.screenshot({ path: path.join(shots, `sliprail-new-${name}.png`) });

test('the overview leads a new administrator to people, a credential and a target', async () => {
  admin = await signIn('admin@example.com.au');
  await admin.getByRole('heading', { name: 'Set up Sliprail' }).waitFor();
  assert.equal(await admin.getByRole('button', { name: 'Request access' }).count(), 0, 'there is nothing to ask for yet');
  await shot(admin, 'overview');
  await admin.setViewportSize({ width: 320, height: 900 });
  assert.equal(await admin.evaluate(() => document.documentElement.scrollWidth), 320, 'the setup list fits a small phone');
  await admin.screenshot({ path: path.join(shots, 'sliprail-new-overview-phone.png'), fullPage: true });
  await admin.setViewportSize({ width: 1280, height: 900 });

  await show(admin, 'users');
  for (const [name, email, role] of [['Olga Operator', 'olga@example.com.au', 'operator'], ['Adam Approver', 'adam@example.com.au', 'approver']]) {
    await admin.getByRole('button', { name: 'Add user' }).click();
    const form = admin.getByRole('dialog');
    await form.getByLabel('Name').fill(name);
    await form.getByLabel('Email').fill(email);
    await form.getByLabel('Role').selectOption(role);
    await form.getByLabel(/Initial password/).fill(password);
    await form.getByRole('button', { name: /Add user|Create/ }).click();
    await admin.getByRole('row', { name: new RegExp(email) }).waitFor();
  }

  await show(admin, 'vault');
  await admin.getByRole('button', { name: 'Add credential' }).first().click();
  const credential = admin.getByRole('dialog', { name: 'Add a credential' });
  await credential.getByLabel('Name', { exact: true }).fill('syd-app-01 ops');
  await credential.getByLabel('Type').selectOption('ssh_password');
  await credential.getByLabel('Username on the host').fill('ops');
  await credential.getByLabel('Password').fill(targetPassword);
  await credential.getByLabel('Use only for these hosts').fill(`127.0.0.1:${hostPort}`);
  await credential.getByRole('button', { name: 'Add credential' }).click();
  await admin.getByRole('row', { name: /syd-app-01 ops/ }).waitFor();

  await show(admin, 'targets');
  await admin.getByRole('button', { name: 'Add target' }).click();
  const target = admin.getByRole('dialog');
  await target.getByLabel('Name', { exact: true }).fill('syd-app-01');
  await target.getByLabel('Hostname or IP address').fill('127.0.0.1');
  await target.getByLabel('Port').fill(String(hostPort));
  await target.getByLabel('Credential', { exact: true }).selectOption({ index: 1 });
  await target.getByRole('button', { name: /Add target|Save/ }).click();
  await admin.getByRole('button', { name: 'Read the host key' }).waitFor();
  await admin.getByText('Host key not saved, so nobody can connect yet').waitFor();
  await shot(admin, 'target-added');
});

test('a terminal that is refused says why', async () => {
  olga = await signIn('olga@example.com.au');
  adam = await signIn('adam@example.com.au');
  await show(olga, 'targets');
  await olga.getByRole('row', { name: /syd-app-01/ }).getByRole('button', { name: 'Request access' }).click();
  await olga.getByLabel('Why do you need access?').fill('Check the uptime');
  await olga.getByRole('dialog').getByRole('button', { name: 'Request access' }).click();
  await olga.getByText('Request sent').waitFor();
  await show(adam, 'requests');
  await adam.getByRole('row', { name: /Check the uptime/ }).getByRole('button', { name: 'Approve', exact: true }).click();
  await adam.getByRole('dialog').getByRole('button', { name: 'Approve' }).click();
  await adam.getByRole('dialog').waitFor({ state: 'hidden' });

  await show(olga, 'requests');
  await olga.getByRole('row', { name: /Check the uptime/ }).getByRole('button', { name: 'Open terminal' }).click();
  await olga.getByText('syd-app-01 cannot be used yet, because its host key is not saved').waitFor();
  await shot(olga, 'refused');
});

test('with the host key saved, the session opens and the setup list goes away', async () => {
  await admin.getByRole('button', { name: 'Read the host key' }).click();
  await admin.getByText(/Before you save it/).waitFor();
  await shot(admin, 'host-key');
  await admin.getByRole('button', { name: 'Save changes' }).click();
  await admin.getByText('syd-app-01 saved').waitFor();

  await show(olga, 'requests');
  await olga.getByRole('row', { name: /Check the uptime/ }).getByRole('button', { name: 'Open terminal' }).click();
  await olga.getByText('Recording', { exact: true }).waitFor();
  await olga.getByRole('button', { name: 'End session' }).click();
  await olga.getByRole('dialog').getByRole('button', { name: 'End session' }).click();
  await show(olga, 'sessions');
  await olga.getByRole('button', { name: 'Play recording' }).first().waitFor();

  await show(admin, 'overview');
  await admin.getByRole('heading', { level: 1, name: 'Overview' }).waitFor();
  await admin.getByRole('button', { name: 'Request access' }).waitFor();
  assert.equal(await admin.getByRole('heading', { name: 'Set up Sliprail' }).count(), 0);
});

test('an import says which approvals it ends before anything changes', async () => {
  const { targets } = await (await admin.context().request.get(`${url}/api/v1/targets/export`)).json();
  targets[0].hostname = '192.0.2.5';
  delete targets[0].credential_id;
  await show(admin, 'targets');
  await admin.getByRole('button', { name: /^More/ }).first().click();
  await admin.getByRole('menuitem', { name: /Import/ }).click();
  await admin.getByLabel('Targets as JSON').fill(JSON.stringify({ targets }));
  await admin.getByRole('button', { name: 'Preview' }).click();
  await admin.getByText(/would end/).waitFor();
  await admin.getByText('credential: syd-app-01 ops to nothing').waitFor();
  await shot(admin, 'import');
  const after = await (await admin.context().request.get(`${url}/api/v1/targets/export`)).json();
  assert.equal(after.targets[0].hostname, '127.0.0.1');
});

test('a restart of the server is explained, and loses nothing that someone has typed', async () => {
  await show(admin, 'users');
  await admin.getByRole('button', { name: 'Add user' }).click();
  await admin.getByRole('dialog').getByLabel('Name').fill('Robin Example');
  const other = await signIn('admin@example.com.au');
  await new Promise((resolve) => server.once('exit', resolve).kill());

  await other.getByRole('button', { name: 'Audit log' }).click();
  await other.getByText('The events could not be loaded.').waitFor();
  assert.equal(await other.getByText('Sliprail does not answer.').count(), 1);
  await shot(other, 'server-away');
  await admin.getByText('Sliprail does not answer.').first().waitFor();

  server = await startServer(binary, ['serve'], dir, url, env);
  await other.getByText('Sliprail does not answer.').waitFor({ state: 'hidden' });
  await other.getByText('auth.login').first().waitFor(); // it was opened while the server was away, so it loads by itself
  await admin.getByText('Sliprail does not answer.').first().waitFor({ state: 'hidden' });
  assert.equal(await admin.getByRole('dialog').getByLabel('Name').inputValue(), 'Robin Example');
});

test('no page raised an error', () => assert.deepEqual(pageErrors, []));
