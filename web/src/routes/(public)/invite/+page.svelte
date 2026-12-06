<script lang="ts">
  import { goto, replaceState } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { loadSession, setSignedIn } from '#lib/auth/session.svelte.ts';
  import { createPasskey } from '#lib/auth/webauthn.ts';
  import Banner from '#lib/components/Banner.svelte';
  import RecoveryCodes from '#lib/components/RecoveryCodes.svelte';
  import TextField from '#lib/components/TextField.svelte';
  import TotpSetup from '#lib/components/TotpSetup.svelte';
  import { t } from '#lib/i18n/en.ts';
  import { leaveGuard } from '#lib/leave-guard.ts';
  import { onMount } from 'svelte';
  import NotFound from '../NotFound.svelte';

  type InviteInfo = components['schemas']['InviteInfo'];
  type InviteFinished = components['schemas']['InviteFinished'];
  type SignedIn = components['schemas']['SignedIn'];
  type TotpEnrolment = components['schemas']['TotpEnrolment'];
  type PasskeyChallenge = components['schemas']['PasskeyChallenge'];

  const TOKEN_KEY = 'aio.inviteToken';

  let token = '';
  let phase = $state<'loading' | 'not-found' | 'expired' | 'failed' | 'accept' | 'codes'>('loading');
  let info = $state<InviteInfo | null>(null);
  let username = $state('');
  let displayName = $state('');
  let email = $state('');
  let password = $state('');
  /** The password branch of the method step; a reload resumes it from what the server holds. */
  let passwordChosen = $state(false);
  /** The new recovery codes and the session they came with live here until the user has saved them. */
  let codes = $state<string[]>([]);
  let signedIn: SignedIn | null = null;
  let error = $state<string | null>(null);
  let busy = $state(false);
  let heading = $state<HTMLElement>();

  const claimed = $derived(info?.claimed ?? null);
  const passwordFlow = $derived(!!claimed && (passwordChosen || (claimed.has_password && !claimed.totp_enabled)));
  /** The same test the server applies before it lets the invite finish. */
  const usable = $derived(
    !!info &&
      !!claimed &&
      ((info.methods.passkey && claimed.passkeys.length > 0) ||
        (info.methods.password_totp && claimed.has_password && claimed.totp_enabled))
  );
  const step = $derived(claimed ? (passwordFlow ? 'password' : 'method') : 'profile');
  const roleName = $derived(
    info?.role === 'viewer' ? t('users.role.viewer') : info?.role === 'operator' ? t('users.role.operator') : (info?.role ?? '')
  );

  /** Calls the invite API with this tab's token, in the header and never in the URL. */
  function call<T>(method: string, path: string, body?: unknown): Promise<T> {
    return api<T>(method, path, body, { headers: { 'x-invite-token': token } });
  }

  const reloadInfo = async () => {
    info = await call<InviteInfo>('GET', '/api/invite/info');
  };

  /**
   * A 404 or 410 means the link no longer works: show that view and drop the stale token, so a
   * reload does not ask the server again. Resolves to the text for anything else.
   */
  function failed(e: unknown): string | null {
    if (e instanceof ApiFailure && (e.status === 404 || e.status === 410)) {
      phase = e.status === 410 ? 'expired' : 'not-found';
      sessionStorage.removeItem(TOKEN_KEY);
      return null;
    }
    return e instanceof ApiFailure ? errorText(e, 'signin') : t('error.passkeyFailed');
  }

  onMount(() => {
    const stopGuard = leaveGuard(() => phase === 'codes');
    void (async () => {
      const fromLink = new URLSearchParams(location.search).get('token');
      if (fromLink) {
        sessionStorage.setItem(TOKEN_KEY, fromLink);
        // Before any request: the token must not stay in the address bar, history or a copied URL.
        try {
          replaceState(resolve('/(public)/invite'), {});
        } catch {
          // The router is not ready yet: edit the entry directly, which is the same thing.
          history.replaceState(history.state, '', resolve('/(public)/invite'));
        }
      }
      token = sessionStorage.getItem(TOKEN_KEY) ?? '';
      // A live session in this browser makes the CSRF layer demand its token on every POST, so
      // pick the token up first; with no session this is a 401 and changes nothing.
      await loadSession().catch(() => undefined);
      if (!token) {
        phase = 'not-found';
        return;
      }
      try {
        await reloadInfo();
        email = info?.email ?? '';
        phase = 'accept';
      } catch (e) {
        // A refused link is a view of its own; anything else (network, server) is a plain load failure.
        if (failed(e) !== null) phase = 'failed';
      }
    })();
    return stopGuard;
  });

  $effect(() => {
    // Move focus to the new view's heading so keyboard and screen-reader users follow along.
    void phase;
    void step;
    heading?.focus();
  });

  /** One action: busy while it runs, any failure shown as text. */
  async function run(action: () => Promise<void>) {
    busy = true;
    error = null;
    try {
      await action();
    } catch (e) {
      error = failed(e);
    } finally {
      busy = false;
    }
  }

  function claim(event: SubmitEvent) {
    event.preventDefault();
    void run(async () => {
      const body: { username: string; display_name: string; email?: string } = {
        username: username.trim(),
        display_name: displayName.trim()
      };
      if (email.trim()) body.email = email.trim();
      await call('POST', '/api/invite/claim', body);
      await reloadInfo();
    });
  }

  function addPasskey() {
    void run(async () => {
      const start = await call<PasskeyChallenge>('POST', '/api/invite/passkey/start');
      const credential = await createPasskey(start.options);
      await call('POST', '/api/invite/passkey/finish', { challenge_id: start.challenge_id, credential });
      await reloadInfo();
    });
  }

  function savePassword(event: SubmitEvent) {
    event.preventDefault();
    void run(async () => {
      await call('POST', '/api/invite/password', { password });
      password = '';
      await reloadInfo();
    });
  }

  const startTotp = () => call<TotpEnrolment>('POST', '/api/invite/totp/start');
  const confirmTotp = (enrolment_id: string, code: string) =>
    call<void>('POST', '/api/invite/totp/confirm', { enrolment_id, code });

  async function totpDone() {
    passwordChosen = false;
    await run(reloadInfo);
  }

  function finish() {
    void run(async () => {
      const done = await call<InviteFinished>('POST', '/api/invite/finish');
      signedIn = done.signed_in;
      codes = done.recovery_codes;
      phase = 'codes';
    });
  }

  async function codesSaved() {
    if (signedIn) setSignedIn(signedIn);
    sessionStorage.removeItem(TOKEN_KEY);
    codes = [];
    // Leaving the page is expected now: the guard has nothing left to protect.
    phase = 'loading';
    await goto(resolve('/(app)'));
  }
</script>

{#if phase === 'loading'}
  <p class="muted">{t('invite.accept.loading')}</p>
{:else if phase === 'not-found'}
  <NotFound />
{:else if phase === 'expired'}
  <div class="step">
    <h1 tabindex="-1" bind:this={heading}>{t('invite.accept.expired.title')}</h1>
    <p class="muted">{t('error.expired')}</p>
  </div>
{:else if phase === 'failed'}
  <div class="step">
    <h1 tabindex="-1" bind:this={heading}>{t('invite.accept.failed.title')}</h1>
    <Banner kind="error" message={t('invite.accept.error.load')} />
  </div>
{:else if phase === 'codes'}
  <div class="step">
    <h1 tabindex="-1" bind:this={heading}>{t('invite.accept.codes.title')}</h1>
    <RecoveryCodes {codes} onsaved={() => void codesSaved()} />
  </div>
{:else}
  <div class="step">
    {#if error}<Banner kind="error" message={error} />{/if}
    {#if step === 'profile'}
      <div>
        <h1 tabindex="-1" bind:this={heading}>{t('invite.accept.profile.title')}</h1>
        <p class="muted">{t('invite.accept.profile.hint', { role: roleName })}</p>
      </div>
      <form onsubmit={claim}>
        <TextField label={t('invite.accept.username')} autocomplete="username" bind:value={username} />
        <TextField label={t('invite.accept.name')} autocomplete="name" bind:value={displayName} />
        <TextField label={t('invite.accept.email')} type="email" autocomplete="email" required={false} bind:value={email} />
        <button type="submit" class="btn filled big" disabled={busy}>{t('invite.accept.continue')}</button>
      </form>
    {:else if step === 'password'}
      <div>
        <h1 tabindex="-1" bind:this={heading}>{t('invite.accept.password')}</h1>
      </div>
      {#if claimed && !claimed.has_password}
        <form onsubmit={savePassword}>
          <TextField label={t('invite.accept.password.label')} type="password" autocomplete="new-password" bind:value={password} />
          <button type="submit" class="btn filled big" disabled={busy}>{t('invite.accept.password.save')}</button>
          <button type="button" class="btn text" disabled={busy} onclick={() => (passwordChosen = false)}>
            {t('invite.accept.back')}
          </button>
        </form>
      {:else}
        <TotpSetup start={startTotp} confirm={confirmTotp} ondone={() => void totpDone()} />
      {/if}
    {:else}
      <div>
        <h1 tabindex="-1" bind:this={heading}>{t('invite.accept.method.title')}</h1>
        <p class="muted">{t('invite.accept.method.hint')}</p>
      </div>
      {#if info && !info.methods.passkey && !info.methods.password_totp}
        <Banner kind="error" message={t('invite.accept.method.none')} />
      {/if}
      {#if info?.methods.passkey}
        <button type="button" class="btn tonal big" disabled={busy} onclick={addPasskey}>
          {t('invite.accept.passkey')}
        </button>
        {#if claimed && claimed.passkeys.length > 0}
          <p class="muted" role="status">{t('invite.accept.passkeyAdded')}</p>
        {/if}
      {/if}
      {#if info?.methods.password_totp}
        <button type="button" class="btn tonal big" disabled={busy} onclick={() => (passwordChosen = true)}>
          {t('invite.accept.password')}
        </button>
        {#if claimed && claimed.has_password && claimed.totp_enabled}
          <p class="muted" role="status">{t('totp.done')}</p>
        {/if}
      {/if}
      <button type="button" class="btn filled big" disabled={busy || !usable} onclick={finish}>
        {t('invite.accept.finish')}
      </button>
    {/if}
  </div>
{/if}

<style>
  .step,
  form {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  h1 {
    margin: 0 0 6px;
    font-size: 28px;
    font-weight: 400;
  }
  p {
    margin: 0;
  }
  .big {
    height: 48px;
    justify-content: center;
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
