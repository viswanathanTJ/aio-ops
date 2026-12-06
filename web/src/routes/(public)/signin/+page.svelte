<script lang="ts">
  import { goto } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { api, ApiFailure } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import type { components } from '#lib/api/client.ts';
  import { loadSession, session, setSignedIn, type SignedIn } from '#lib/auth/session.svelte.ts';
  import { usePasskey } from '#lib/auth/webauthn.ts';
  import Banner from '#lib/components/Banner.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import TextField from '#lib/components/TextField.svelte';
  import { t } from '#lib/i18n/en.ts';
  import { onMount, tick } from 'svelte';

  type PasswordStep = components['schemas']['PasswordStep'];
  type PasskeyChallenge = components['schemas']['PasskeySigninChallenge'];

  let step = $state<'choose' | 'password' | 'second' | 'recovery'>('choose');
  let username = $state('');
  let password = $state('');
  let code = $state('');
  let ticket = $state<string | null>(null);
  let methods = $state<string[]>([]);
  let error = $state<string | null>(null);
  let busy = $state(false);

  class PasskeyCancelled extends Error {}

  async function askPasskey(options: object) {
    try {
      return await usePasskey(options);
    } catch {
      throw new PasskeyCancelled();
    }
  }

  /** Runs one action: busy while it runs, any failure shown as text. */
  async function run(action: () => Promise<void>) {
    busy = true;
    error = null;
    try {
      await action();
    } catch (e) {
      error =
        e instanceof ApiFailure
          ? errorText(e, 'signin')
          : e instanceof PasskeyCancelled
            ? t('error.passkeyFailed')
            : t('error.network');
    } finally {
      busy = false;
    }
  }

  async function done(signedIn: SignedIn, viaRecovery = false) {
    setSignedIn(signedIn);
    if (viaRecovery) sessionStorage.setItem('aio.recoveryLeft', String(signedIn.recovery_codes_left));
    await goto(resolve('/(app)'));
  }

  // A live session needs its CSRF token before any POST, so load it here; a
  // signed-in visitor has nothing to do on this page and goes home.
  onMount(() => {
    void loadSession()
      .then(() => {
        if (session.value) return goto(resolve('/(app)'));
      })
      .catch(() => {
        // Unreachable server: the form shows the failure when it is used.
      });
  });

  let heading = $state<HTMLHeadingElement>();

  function go(next: typeof step) {
    step = next;
    error = null;
    code = '';
    // The heading is re-rendered for the new step; focus it once it exists.
    void tick().then(() => heading?.focus());
  }

  function submitPassword(event: SubmitEvent) {
    event.preventDefault();
    void run(async () => {
      const res = await api<PasswordStep>('POST', '/api/auth/password', { username, password });
      ticket = res.ticket;
      methods = res.methods;
      password = '';
      go(!res.methods.includes('totp') && res.methods.includes('recovery') ? 'recovery' : 'second');
    });
  }

  function submitTotp(event: SubmitEvent) {
    event.preventDefault();
    void run(async () => done(await api<SignedIn>('POST', '/api/auth/totp', { ticket, code })));
  }

  function submitRecovery(event: SubmitEvent) {
    event.preventDefault();
    void run(async () => {
      const body = ticket ? { ticket, code } : { username, code };
      await done(await api<SignedIn>('POST', '/api/auth/recovery', body), true);
    });
  }

  function signInWithPasskey() {
    void run(async () => {
      const start = await api<PasskeyChallenge>('POST', '/api/auth/passkey/start', {});
      const credential = await askPasskey(start.options);
      await done(await api<SignedIn>('POST', '/api/auth/passkey/finish', { challenge_id: start.challenge_id, credential }));
    });
  }
</script>

{#if step === 'choose'}
  <div class="step">
    <div>
      <h1 tabindex="-1" bind:this={heading}>{t('signin.title')}</h1>
      <p class="muted">{t('signin.subtitle')}</p>
    </div>
    {#if error}<Banner kind="error" message={error} />{/if}
    <button type="button" class="btn filled big" disabled={busy} onclick={signInWithPasskey}>
      <Icon name="passkey" />{t('signin.passkey')}
    </button>
    <div class="links">
      <button type="button" class="btn text" onclick={() => go('password')}>{t('signin.password.link')}</button>
      <button type="button" class="btn text" onclick={() => go('recovery')}>{t('signin.recovery.link')}</button>
    </div>
  </div>
{:else if step === 'password'}
  <form class="step" onsubmit={submitPassword}>
    <h1 tabindex="-1" bind:this={heading}>{t('signin.title')}</h1>
    {#if error}<Banner kind="error" message={error} />{/if}
    <TextField label={t('signin.username')} autocomplete="username" bind:value={username} />
    <TextField label={t('signin.password')} type="password" autocomplete="current-password" bind:value={password} />
    <button type="submit" class="btn filled big" disabled={busy}>{t('signin.continue')}</button>
    <div class="links">
      <button type="button" class="btn text" onclick={() => go('choose')}>{t('signin.back')}</button>
    </div>
  </form>
{:else if step === 'second'}
  <div class="step">
    <div>
      <h1 tabindex="-1" bind:this={heading}>{t('signin.totp.title')}</h1>
      {#if methods.includes('totp')}<p class="muted">{t('signin.totp.hint')}</p>{/if}
    </div>
    {#if error}<Banner kind="error" message={error} />{/if}
    {#if methods.includes('totp')}
      <form class="step" onsubmit={submitTotp}>
        <TextField label={t('signin.totp.code')} autocomplete="one-time-code" inputmode="numeric" bind:value={code} />
        <button type="submit" class="btn filled big" disabled={busy}>{t('signin.verify')}</button>
      </form>
    {/if}
    <div class="links">
      {#if methods.includes('passkey')}
        <button type="button" class="btn text" disabled={busy} onclick={signInWithPasskey}>{t('signin.passkey.link')}</button>
      {/if}
      {#if methods.includes('recovery')}
        <button type="button" class="btn text" onclick={() => go('recovery')}>{t('signin.recovery.link')}</button>
      {/if}
      <button type="button" class="btn text" onclick={() => { ticket = null; go('choose'); }}>{t('signin.back')}</button>
    </div>
  </div>
{:else}
  <form class="step" onsubmit={submitRecovery}>
    <div>
      <h1 tabindex="-1" bind:this={heading}>{t('signin.recovery.title')}</h1>
      <p class="muted">{t('signin.recovery.hint')}</p>
    </div>
    {#if error}<Banner kind="error" message={error} />{/if}
    {#if !ticket}
      <TextField label={t('signin.username')} autocomplete="username" bind:value={username} />
    {/if}
    <TextField label={t('signin.recovery.code')} autocomplete="off" bind:value={code} />
    <button type="submit" class="btn filled big" disabled={busy}>{t('signin.verify')}</button>
    <div class="links">
      <button type="button" class="btn text" onclick={() => go(ticket ? 'second' : 'choose')}>{t('signin.back')}</button>
    </div>
  </form>
{/if}

<style>
  .step {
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
  .links {
    display: flex;
    flex-wrap: wrap;
    justify-content: center;
    gap: 4px 8px;
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
