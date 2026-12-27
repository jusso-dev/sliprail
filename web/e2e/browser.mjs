// The browser of the tests: Chrome, or the one that BROWSER names (firefox or webkit, which is the engine of Safari).
import { chromium, firefox, webkit } from 'playwright-core';

export function launchBrowser() {
  const other = { firefox, webkit }[process.env.BROWSER];
  return other ? other.launch() : chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? 'chrome' });
}
