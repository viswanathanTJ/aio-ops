<script lang="ts">
  import Lockout from '#lib/access/signin/Lockout.svelte';
  import { createSigninMachine, goOn } from '#lib/access/signin/machine.svelte.ts';
  import Main from '#lib/access/signin/Main.svelte';
  import { safeNext } from '#lib/access/signin/next.ts';
  import Password from '#lib/access/signin/Password.svelte';
  import RateLimit from '#lib/access/signin/RateLimit.svelte';
  import Recovery from '#lib/access/signin/Recovery.svelte';
  import Totp from '#lib/access/signin/Totp.svelte';
  import { loadSession, session } from '#lib/auth/session.svelte.ts';
  import { BrandShell, Chip, Steps } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import { onMount, tick, untrack } from 'svelte';

  const blank = () => Array<string>(6).fill('');

  /** Where to go after signing in: a checked same-origin `?next=` path, filled in on mount. */
  const target: { next: string | null } = { next: null };
  const m = createSigninMachine(undefined, target);
  // No sign-in call until the session has loaded: a live session's POSTs need its CSRF token.
  m.ready = false;

  // No API carries the public URL: the chip names the host this page was served from.
  let host = $state('');
  let username = $state('');
  let password = $state('');
  let digits = $state(blank());
  let recUsername = $state('');
  let recCode = $state('');

  // A live session needs its CSRF token before any POST, so load it here; a signed-in visitor has
  // nothing to do on this page and goes on.
  onMount(() => {
    host = location.host;
    target.next = safeNext(new URLSearchParams(location.search).get('next'), location.origin);
    void loadSession()
      .then(() => {
        if (session.value) return goOn(target.next);
      })
      .catch(() => {
        // Unreachable server: the form shows the failure when it is used.
      })
      .finally(() => {
        m.ready = true;
      });
    return () => m.destroy();
  });

  // Keyboard and screen-reader users follow the move to a new view.
  let shown: string | undefined;
  $effect(() => {
    const view = m.view;
    if (shown !== undefined && shown !== view) {
      void tick().then(() => document.querySelector<HTMLElement>(`[data-step="${view}"] h1`)?.focus());
      // Recovery by username: start from the name already typed for the password, if any.
      untrack(() => {
        if (view === 'rec' && !m.hasTicket && !recUsername.trim()) recUsername = username.trim();
      });
    }
    shown = view;
  });

  async function submitPassword() {
    await m.submitPassword(username.trim(), password);
    if (m.view !== 'pw') password = '';
  }

  async function submitTotp() {
    await m.submitTotp(digits.join(''));
    // A wrong code starts over from the first box.
    if (m.view === 'totp' && m.message) {
      digits = blank();
      // The boxes were disabled while the call ran; let them come back first.
      await tick();
      document.querySelector<HTMLInputElement>('[data-step="totp"] input')?.focus();
    }
  }

  async function submitRecovery() {
    await m.submitRecovery(recCode.trim(), m.hasTicket ? undefined : recUsername.trim());
  }
</script>

<BrandShell>
  {#snippet foot()}{t('access.signin.foot')}{/snippet}
  {#if m.view === 'main' && host}<Chip dot>{host}</Chip>{/if}
  <Steps current={m.view} direction={m.direction}>
    <section data-step="main"><Main {m} /></section>
    <section data-step="pw"><Password {m} bind:username bind:password onsubmit={submitPassword} /></section>
    <section data-step="totp"><Totp {m} bind:digits onsubmit={submitTotp} /></section>
    <section data-step="rec">
      <Recovery {m} bind:username={recUsername} bind:code={recCode} onsubmit={submitRecovery} />
    </section>
    <section data-step="lock"><Lockout {m} /></section>
    <section data-step="rate"><RateLimit {m} /></section>
  </Steps>
</BrandShell>
