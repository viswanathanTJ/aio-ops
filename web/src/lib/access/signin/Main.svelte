<!-- The first sign-in view: passkey first, the other ways behind a disclosure. -->
<script lang="ts">
  import PasskeyError from '#lib/access/PasskeyError.svelte';
  import { Button, Note } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import StepHead from '../StepHead.svelte';
  import type { SigninMachine } from './machine.svelte.ts';

  let { m }: { m: SigninMachine } = $props();

  let actions = $state<HTMLElement>();

  // After the browser refuses a passkey, focus returns to the passkey button once it is usable again.
  $effect(() => {
    if (m.passkeyError && !m.busy) actions?.querySelector<HTMLButtonElement>('button')?.focus();
  });
</script>

<StepHead title={t('access.signin.title')} sub={t('access.signin.sub')} />
<!-- Both carry role=alert themselves: no live region around them, or they are read twice. -->
{#if m.passkeyError}
  <PasskeyError error={m.passkeyError} mode="signin">{t('access.signin.cancelled')}</PasskeyError>
{:else if m.message}
  <Note kind="bad">{m.message}</Note>
{/if}
<div class="actions" bind:this={actions}>
  <Button icon="fingerprint" busy={m.busy} disabled={!m.ready} onclick={() => void m.signInWithPasskey()}>
    {m.busy ? t('access.signin.waiting') : t('access.signin.passkey')}
  </Button>
  <button
    type="button"
    class="other"
    aria-expanded={m.otherOpen}
    aria-controls="signin-other"
    onclick={() => (m.otherOpen = !m.otherOpen)}
  >
    {t('access.signin.other')}
  </button>
</div>
<div class="actions" id="signin-other" hidden={!m.otherOpen}>
  <Button variant="ghost" icon="password" disabled={m.busy || !m.ready} onclick={() => (m.view = 'pw')}>{t('access.signin.pwAndCode')}</Button>
  <Button variant="ghost" icon="safety_check" disabled={m.busy || !m.ready} onclick={() => (m.view = 'rec')}>
    {t('access.signin.recoveryCode')}
  </Button>
</div>

<style>
  .actions {
    display: flex;
    flex-direction: column;
    gap: var(--b-s3);
  }
  .actions[hidden] {
    display: none;
  }
  /* The brand link look, as a disclosure button (Button takes no aria-expanded). */
  .other {
    min-height: 44px;
    align-self: center;
    background: none;
    border: 0;
    color: var(--b-ink-2);
    font: 500 var(--b-t-sm) var(--b-font);
    padding: var(--b-s2);
    border-radius: var(--b-s2);
    cursor: pointer;
    -webkit-tap-highlight-color: transparent;
  }
  .other:hover {
    color: var(--b-ink);
  }
  .other:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
</style>
