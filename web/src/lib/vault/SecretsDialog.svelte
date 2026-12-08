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
  let challenge: SecretsStart | null = null;

  const titleId = $props.id();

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
        challenge = null;
        dialog.showModal();
        void begin();
      }
    } else if (dialog.open) {
      dialog.close();
    }
  });

  async function begin() {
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
        { challenge_id: challenge.challenge_id, credential, with_sudo: secretsStep.withSudo },
        { noSudoRetry: true }
      );
      // A combined grant rotates the session: the old CSRF token no longer works.
      if (granted.csrf_token) setCsrf(granted.csrf_token);
      busy = false;
      finishSecrets();
    } catch (e) {
      busy = false;
      if (e instanceof ApiFailure && e.code === 'mismatch') {
        error = t('vault.stepup.failed');
        // The challenge is used up: ask for a new one.
        phase = 'loading';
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
  oncancel={(e) => {
    e.preventDefault();
    cancelSecrets();
  }}
>
  <div class="mark"><Icon name="fingerprint" /></div>
  <h2 id={titleId}>{t('vault.stepup.title')}</h2>
  <p class="muted">{t('vault.stepup.body')}</p>

  {#if error}
    <Note kind="bad">{error}</Note>
  {/if}

  {#if phase === 'loading'}
    <p class="muted" role="status">{t('vault.stepup.loading')}</p>
  {:else if phase === 'nopasskey'}
    <Note kind="info">
      {t('vault.stepup.noPasskey')}
      <a href={resolve('/(app)/account')} onclick={cancelSecrets}>{t('vault.stepup.noPasskeyLink')}</a>
    </Note>
  {/if}

  <div class="actions">
    {#if phase === 'ready'}
      <Button icon="passkey" {busy} onclick={confirm}>{t('vault.stepup.use')}</Button>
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
    font-size: 40px;
    color: var(--b-accent);
  }
  .mark :global(.ms) {
    font-size: 40px;
  }
  .stepup :global(.b-note) {
    text-align: left;
  }
  .stepup .actions {
    justify-content: center;
    flex-direction: column;
  }
</style>
