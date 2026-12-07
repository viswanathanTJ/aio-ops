import { en } from '../../web/src/lib/i18n/en.ts';
import { ensureOwner, signIn } from '../fixtures/owner.ts';
import { expect, test } from '../fixtures/server.ts';

// Smoke test of the e2e fake agent (crates/test-support): the server talks to it as to the real
// agent, and its control socket changes what the agent answers. `useFakeAgent` makes the fixture
// start the server with `startServer({ fakeAgent: true })`.
test.use({ useFakeAgent: true });

test('the dashboard renders the fake agent host info', async ({ page, server, agent, fakeAgent }) => {
  await signIn(page, await ensureOwner(page, server));
  await agent.start();

  // The server pings the agent every 5 s, so it reports the agent up within that long.
  await expect(async () => {
    await page.goto('/');
    await expect(page.getByRole('heading', { name: en['dashboard.host.title'], exact: true })).toBeVisible({
      timeout: 1000
    });
  }).toPass({ timeout: 12_000, intervals: [500] });
  await expect(page.getByText('fake-host.example.com')).toBeVisible();
  await expect(page.getByText('Fake Linux 1.0')).toBeVisible();
  await expect(page.getByText(en['dashboard.agentDown'])).toHaveCount(0);

  // The control socket accepts scenarios and refuses nonsense.
  await fakeAgent.scenario('core', 'delay_ms:0');
  await expect(fakeAgent.scenario('core', 'explode')).rejects.toThrow(/unknown core scenario/);
});
