<script lang="ts">
  import PasskeyError from '#lib/access/PasskeyError.svelte';
  import { passkeyErrorName } from '#lib/auth/webauthn.ts';
  import { Badge, Button, Note, SuccessCheck } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import StepHead from '../StepHead.svelte';

  /**
   * `failure` is what the browser threw; `failureText` is a server failure already put in words.
   * Either one turns the button into "Try again".
   */
  const p: {
    busy: boolean;
    created: boolean;
    failure: unknown;
    failureText: string | null;
    oncreate: () => void;
    onback: () => void;
  } = $props();

  const failed = $derived(p.failure !== null || p.failureText !== null);
  // "Cancelled. Nothing was saved." fits only the person (or the device) backing out.
  const cancelled = $derived(['NotAllowedError', 'AbortError'].includes(passkeyErrorName(p.failure)));
  const label = $derived(
    p.busy
      ? t('access.setup.passkey.waiting')
      : p.created
        ? t('access.setup.passkey.created')
        : failed
          ? t('access.setup.passkey.retry')
          : t('access.setup.passkey.cta')
  );
</script>

<StepHead title={t('access.setup.passkey.title')} sub={t('access.setup.passkey.sub')}>
  {#if p.created}<SuccessCheck size={72} sparks={false} />{:else}<Badge icon="passkey" />{/if}
</StepHead>
<div class="msg" aria-live="polite">
  {#if p.failureText}
    <Note kind="bad">{p.failureText}</Note>
  {:else if p.failure !== null}
    {#if cancelled}
      <PasskeyError error={p.failure} mode="register">{t('access.setup.passkey.cancelled')}</PasskeyError>
    {:else}
      <PasskeyError error={p.failure} mode="register" />
    {/if}
  {/if}
</div>
<div class="actions">
  <Button busy={p.busy} disabled={p.created} icon={p.created ? 'check_circle' : 'fingerprint'} onclick={p.oncreate}>
    {label}
  </Button>
  <Button variant="link" disabled={p.busy || p.created} onclick={p.onback}>{t('access.setup.back')}</Button>
</div>

<style>
  .msg:empty {
    display: none;
  }
  .actions {
    display: flex;
    flex-direction: column;
    gap: var(--b-s2);
  }
</style>
