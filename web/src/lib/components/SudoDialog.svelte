<script lang="ts">
  import { api, ApiFailure } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import type { components } from '#lib/api/client.ts';
  import { registerSudoHandler, setCsrf } from '#lib/auth/session.svelte.ts';
  import { usePasskey } from '#lib/auth/webauthn.ts';
  import PasskeyError from '#lib/access/PasskeyError.svelte';
  import { t } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';
  import Banner from './Banner.svelte';
  import TextField from './TextField.svelte';

  type SudoStart = components['schemas']['SudoStart'];
  type SudoGranted = components['schemas']['SudoGranted'];

  let dialog: HTMLDialogElement;
  let passkeyButton = $state<HTMLButtonElement>();
  let phase = $state<'loading' | 'passkey' | 'password' | 'failed'>('loading');
  let error = $state<string | null>(null);
  /** A browser rejection of the passkey prompt; server failures stay in `error`. */
  let passkeyFailure = $state<{ error: unknown } | null>(null);
  let busy = $state(false);
  let password = $state('');
  let code = $state('');
  let challenge: SudoStart | null = null;
  let settle: { resolve: () => void; reject: (e: Error) => void } | null = null;
  /** The request the open dialog answers, so a second `open()` joins it instead of orphaning it. */
  let current: Promise<void> | null = null;

  const titleId = $props.id();

  onMount(() => {
    const unregister = registerSudoHandler(open);
    return () => {
      unregister();
      settle?.reject(new Error(t('sudo.cancelled')));
      settle = null;
    };
  });

  function open(): Promise<void> {
    if (settle && current) return current;
    current = new Promise<void>((resolve, reject) => {
      settle = { resolve, reject };
      phase = 'loading';
      error = null;
      passkeyFailure = null;
      busy = false;
      password = '';
      code = '';
      challenge = null;
      dialog.showModal();
      void begin();
    });
    return current;
  }

  async function begin() {
    try {
      const start = await api<SudoStart>('POST', '/api/auth/sudo/start', undefined, { noSudoRetry: true });
      challenge = start;
      if (start.method === 'passkey') phase = 'passkey';
      else if (start.method === 'password_totp') phase = 'password';
      else fail(t('error.internal'));
    } catch (e) {
      fail(e instanceof ApiFailure ? errorText(e) : t('error.network'));
    }
  }

  function fail(message: string) {
    error = message;
    phase = 'failed';
  }

  async function finish(body: Record<string, unknown>) {
    busy = true;
    error = null;
    try {
      const granted = await api<SudoGranted>('POST', '/api/auth/sudo/finish', body, { noSudoRetry: true });
      setCsrf(granted.csrf_token);
      close();
      settle?.resolve();
      settle = null;
    } catch (e) {
      error = e instanceof ApiFailure ? errorText(e, 'signin') : t('error.network');
    } finally {
      busy = false;
    }
  }

  async function confirmWithPasskey() {
    if (!challenge?.options) return;
    busy = true;
    error = null;
    passkeyFailure = null;
    try {
      const credential = await usePasskey(challenge.options);
      busy = false;
      await finish({ challenge_id: challenge.challenge_id, credential });
    } catch (e) {
      busy = false;
      passkeyFailure = { error: e };
    }
  }

  function confirmWithPassword(event: SubmitEvent) {
    event.preventDefault();
    void finish({ password, code });
  }

  function close() {
    if (dialog.open) dialog.close();
    password = '';
    code = '';
  }

  function cancel() {
    close();
    settle?.reject(new Error(t('sudo.cancelled')));
    settle = null;
  }

  $effect(() => {
    if (phase === 'passkey') passkeyButton?.focus();
  });
</script>

<!-- Escape fires `cancel`; the browser keeps focus inside a modal dialog. -->
<dialog bind:this={dialog} aria-labelledby={titleId} oncancel={(e) => { e.preventDefault(); cancel(); }}>
  <h2 id={titleId}>{t('sudo.title')}</h2>
  <p class="muted">{t('sudo.hint')}</p>

  {#if phase === 'loading'}
    <p class="muted">{t('sudo.loading')}</p>
  {/if}

  {#if error}
    <Banner kind="error" message={error} />
  {/if}
  {#if passkeyFailure}
    <PasskeyError error={passkeyFailure.error} mode="signin" />
  {/if}

  {#if phase === 'passkey'}
    <div class="actions">
      <button type="button" class="btn text" onclick={cancel}>{t('sudo.cancel')}</button>
      <button
        type="button"
        class="btn filled"
        bind:this={passkeyButton}
        disabled={busy}
        onclick={confirmWithPasskey}
      >
        {t('sudo.passkey')}
      </button>
    </div>
  {:else if phase === 'password'}
    <form onsubmit={confirmWithPassword}>
      <TextField label={t('signin.password')} type="password" autocomplete="current-password" bind:value={password} focusOnMount />
      <TextField label={t('signin.totp.code')} autocomplete="one-time-code" inputmode="numeric" bind:value={code} />
      <div class="actions">
        <button type="button" class="btn text" onclick={cancel}>{t('sudo.cancel')}</button>
        <button type="submit" class="btn filled" disabled={busy}>{t('sudo.confirm')}</button>
      </div>
    </form>
  {:else if phase === 'failed'}
    <div class="actions">
      <button type="button" class="btn text" onclick={cancel}>{t('sudo.cancel')}</button>
    </div>
  {/if}
</dialog>

<style>
  dialog {
    width: min(420px, calc(100vw - 32px));
    padding: 24px;
    border: 0;
    border-radius: var(--r-xl);
    background: var(--surface-c-high);
    color: var(--on-surface);
    box-shadow: var(--shadow);
  }
  dialog::backdrop {
    background: rgb(0 0 0 / 0.5);
  }
  dialog[open] {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  h2 {
    margin: 0;
    font-size: var(--fs-headline);
    font-weight: 400;
  }
  p {
    margin: 0;
  }
  form {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
