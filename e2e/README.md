# E2E tests

Playwright (Chromium only) drives the real `aio-ops` binary with the real embedded web UI.

## Run

```sh
export CARGO_TARGET_DIR=$HOME/.cache/aio-ops/target   # optional; default is ./target
make e2e
```

`make e2e` builds the web UI (`make web`), builds the binary with `AIO_OPS_REQUIRE_UI=1` (so a
missing UI is a build error, not the "UI not built" stub), installs dependencies and Chromium,
then runs the suite. To iterate once built: `npm --prefix e2e test -- tests/shell.spec.ts`.

The binary is `$AIO_OPS_BIN`, else `${CARGO_TARGET_DIR:-<repo>/target}/debug/aio-ops`.

## Fixtures (`fixtures/server.ts`)

Import `test` and `expect` from `../fixtures/server.ts`, not from `@playwright/test`.

- `server`: `{ url, dataDir, stdout(), stop() }`. Each spec **file** gets its own server on a free
  port with a fresh temp data dir, started on first use and killed (temp dir removed) when the
  next file starts or the worker ends. Tests in a file normally share it, but **do not rely on that**: after a
  failed test Playwright restarts the worker and the next test gets a fresh server. Each test
  must set up what it needs (`agent.start()` and `agent.stop()` are idempotent). `baseURL` is set to `server.url`, so `page.goto('/')` works.
- `agent`: `{ start(), stop() }` runs `aio-ops agent` on the server's socket as the current,
  non-root user (read-only operations only). The server notices it within about 5 s (keepalive).
  `AIO_OPS_SERVER_USER` is set to a user that does not exist, so the agent allows the current uid
  and skips the root chown of the socket.
- `useFakeAgent` (option, `test.use({ useFakeAgent: true })`): `agent.start()` runs `aio-ops-fake-agent`
  (crates/test-support; `make e2e` builds it next to `aio-ops`, or set `$AIO_OPS_FAKE_AGENT_BIN`)
  instead of `aio-ops agent`. The `fakeAgent` fixture then has `scenario(lane, name)`, which
  selects a scenario over the agent's control socket (`<socket>.ctl`): lane `core` takes
  `delay_ms:<n>[:<Op>]`, `drop_next[:<Op>]` and `reset`; each lane documents its own names in
  `fixtures/scenarios/<lane>.ts`. `startServer({ fakeAgent: true })` is the same without the fixtures.
- `expectNoThirdPartyRequests(page)`: call before `goto`; the test fails at its end if any non-localhost
  request happened (an auto fixture runs the check).
- `await collectCspViolations(page)`: call before `goto`; `.all()` lists `securitypolicyviolation`
  events and CSP console errors.

## Write a new spec

```ts
import { expect, test } from '../fixtures/server.ts';

test('something', async ({ page, server, agent }) => {
  await agent.start(); // only if the test needs the agent
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Host' })).toBeVisible();
});
```

Put it in `tests/<area>.spec.ts`. Assert on user-visible text and roles, and take UI strings from
`web/src/lib/i18n/en.ts`. Never relax the CSP to make a test pass.
