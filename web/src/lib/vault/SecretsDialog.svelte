<script lang="ts">
  import { resolve } from '$app/paths';
  import { api, ApiFailure } from '#lib/api/client.ts';
  import { setCsrf } from '#lib/auth/session.svelte.ts';
  import { usePasskey } from '#lib/auth/webauthn.ts';
  import { Button, Note } from '#lib/brand/index.ts';
  import Icon from '#lib/components/Icon.svelte';
  import { t } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';
  import { vaultErrorText, type SecretsGranted, type SecretsStart } from './api.ts';
  import { cancelSecrets, finishSecrets, registerSecretsDialog, secretsStep } from './stepup.svelte.ts';

  let dialog: HTMLDialogElement;
  let phase = $state<'loading' | 'ready' | 'nopasskey' | 'failed'>('loading');
  let error = $state<string | null>(null);
  let busy = $state(false);
  let again = $state(false);
  let signInOff = $state(false);
  let challenge: SecretsStart | null = null;

  const titleId = $props.id();
  const bodyId = `${titleId}-body`;

  onMount(() => {
    const unregister = registerSecretsDialog();
    return () => {
      unregister();
      if (secretsStep.open) cancelSecrets();
    };
  });

  // The step-up opens and closes with `secretsStep.open`.
  $effect(() => {
    if (secretsStep.open) {
      if (!dialog.open) {
        phase = 'loading';
        error = null;
        busy = false;
        again = false;
        signInOff = false;
        challenge = null;
        dialog.showModal();
        void begin();
      }
    } else if (dialog.open) {
      dialog.close();
    }
  });

  // Focus the primary button once the passkey is ready (or the retry is offered), as the sudo dialog does.
  // With "Use passkey" hidden (sign-in off), Cancel is the only button: focus it.
  $effect(() => {
    if (signInOff) dialog.querySelector<HTMLElement>('.b-btn.ghost')?.focus();
  });

  $effect(() => {
    if (phase === 'ready' || phase === 'failed') dialog.querySelector<HTMLElement>('.b-btn.primary')?.focus();
  });

  async function begin() {
    phase = 'loading';
    try {
      challenge = await api<SecretsStart>('POST', '/api/auth/secrets/start', undefined, { noSudoRetry: true });
      phase = 'ready';
    } catch (e) {
      if (e instanceof ApiFailure && e.code === 'passkey_required') {
        phase = 'nopasskey';
        return;
      }
      error = vaultErrorText(e);
      phase = 'failed';
    }
  }

  async function confirm() {
    if (!challenge || busy) return;
    busy = true;
    error = null;
    const sentSudo = secretsStep.withSudo;
    let credential: unknown;
    try {
      credential = await usePasskey(challenge.options);
    } catch {
      // The browser said no (cancelled or no matching key). The challenge is still good.
      busy = false;
      error = t('vault.stepup.failed');
      return;
    }
    try {
      const granted = await api<SecretsGranted>(
        'POST',
        '/api/auth/secrets/finish',
        { challenge_id: challenge.challenge_id, credential, with_sudo: sentSudo },
        { noSudoRetry: true }
      );
      // A combined grant rotates the session: the old CSRF token no longer works.
      if (granted.csrf_token) setCsrf(granted.csrf_token);
      busy = false;
      if (secretsStep.withSudo && !sentSudo) {
        // A caller that needs sudo joined after this assertion was sent: a secrets-only grant is
        // not enough for it, so ask once more, with sudo.
        again = true;
        await begin();
        return;
      }
      finishSecrets();
    } catch (e) {
      busy = false;
      if (e instanceof ApiFailure && e.code === 'forbidden') {
        // Sudo follows the sign-in settings; the challenge was not used up.
        error = t('vault.stepup.passkeySignInOff');
        // Asking again cannot help: only Cancel is left.
        signInOff = true;
        return;
      }
      if (e instanceof ApiFailure && e.code === 'mismatch') {
        error = t('vault.stepup.failed');
        // The challenge is used up: ask for a new one.
        await begin();
        return;
      }
      error = vaultErrorText(e);
    }
  }
</script>

<!-- Escape fires `cancel`; the browser keeps focus inside a modal dialog. -->
<dialog
  bind:this={dialog}
  class="modal stepup"
  aria-labelledby={titleId}
  aria-describedby={bodyId}
  oncancel={(e) => {
    e.preventDefault();
    cancelSecrets();
  }}
>
  <div class="mark"><Icon name="fingerprint" /></div>
  <h2 id={titleId}>{t('vault.stepup.title')}</h2>
  <p id={bodyId} class="muted">{t('vault.stepup.body')}</p>

  {#if again}
    <p class="muted again">{t('vault.stepup.again')}</p>
  {/if}
  {#if error}
    <Note kind="bad">{error}</Note>
  {/if}

  {#if phase === 'loading'}
    <p class="muted" role="status">{t('vault.stepup.loading')}</p>
  {:else if phase === 'nopasskey'}
    <Note kind="info">
      {t('vault.stepup.noPasskey')}
      <!-- resolve() plus an in-page anchor; the rule only accepts a bare resolve() call -->
      <!-- eslint-disable-next-line svelte/no-navigation-without-resolve -->
      <a href={resolve('/(app)/account') + '#passkeys-title'} onclick={cancelSecrets}>{t('vault.stepup.noPasskeyLink')}</a>
    </Note>
  {/if}

  <div class="actions">
    {#if phase === 'ready' && !signInOff}
      <Button icon="passkey" {busy} onclick={confirm}>{t('vault.stepup.use')}</Button>
    {/if}
    {#if phase === 'failed'}
      <Button
        onclick={() => {
          error = null;
          void begin();
        }}>{t('vault.stepup.retry')}</Button>
    {/if}
    <Button variant="ghost" onclick={cancelSecrets}>{t('vault.stepup.cancel')}</Button>
  </div>
</dialog>

<style>
  .stepup {
    text-align: center;
    align-items: stretch;
  }
  .mark {
    font-size: var(--b-t-2xl);
    color: var(--b-accent);
  }
  .mark :global(.ms) {
    font-size: var(--b-t-2xl);
  }
  .again {
    margin: 0;
    font-size: var(--b-t-sm);
  }
  .stepup :global(.b-note) {
    text-align: left;
  }
  .stepup .actions {
    justify-content: center;
    flex-direction: column;
  }
</style>
