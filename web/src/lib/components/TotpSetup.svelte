<script lang="ts">
  import { ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { t } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';
  import Banner from './Banner.svelte';
  import TextField from './TextField.svelte';

  type TotpEnrolment = components['schemas']['TotpEnrolment'];

  let {
    start,
    confirm,
    ondone
  }: {
    start: () => Promise<TotpEnrolment>;
    confirm: (enrolment_id: string, code: string) => Promise<void>;
    ondone: () => void;
  } = $props();

  let enrolment = $state<TotpEnrolment | null>(null);
  let code = $state('');
  let error = $state<string | null>(null);
  let busy = $state(false);

  function failed(e: unknown): string {
    return e instanceof ApiFailure ? errorText(e, 'signin') : t('error.internal');
  }

  onMount(async () => {
    try {
      enrolment = await start();
    } catch (e) {
      error = failed(e);
    }
  });

  // The server sends the QR as one script-free <svg>; the CSP allows it only as a data: image.
  const qr = $derived(enrolment ? `data:image/svg+xml;base64,${btoa(enrolment.qr_svg)}` : '');

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (!enrolment) return;
    busy = true;
    error = null;
    try {
      await confirm(enrolment.enrolment_id, code.trim());
      ondone();
    } catch (e) {
      error = failed(e);
    } finally {
      busy = false;
    }
  }
</script>

<div class="totp">
  <p class="muted">{t('totp.hint')}</p>
  {#if error}<Banner kind="error" message={error} />{/if}
  {#if enrolment}
    <img class="qr" src={qr} alt={t('totp.qr')} width="200" height="200" />
    <details>
      <summary>{t('totp.manual')}</summary>
      <dl>
        <dt>{t('totp.secret')}</dt>
        <dd class="mono" data-testid="totp-secret">{enrolment.secret}</dd>
        <dt>{t('totp.uri')}</dt>
        <dd class="mono uri" data-testid="totp-uri">{enrolment.otpauth_uri}</dd>
      </dl>
    </details>
    <form onsubmit={submit}>
      <TextField label={t('totp.code')} autocomplete="one-time-code" inputmode="numeric" bind:value={code} />
      <button type="submit" class="btn filled" disabled={busy}>{t('totp.confirm')}</button>
    </form>
  {:else if !error}
    <p class="muted">{t('totp.starting')}</p>
  {/if}
</div>

<style>
  .totp {
    display: flex;
    flex-direction: column;
    gap: 16px;
    align-items: flex-start;
  }
  p {
    margin: 0;
  }
  .qr {
    background: #fff;
    padding: 8px;
    border-radius: var(--r-m);
  }
  summary {
    cursor: pointer;
    color: var(--primary);
  }
  dl {
    margin: 8px 0 0;
  }
  dt {
    font-size: var(--fs-label);
    color: var(--on-surface-variant);
  }
  dd {
    margin: 0 0 8px;
    overflow-wrap: anywhere;
  }
  form {
    align-self: stretch;
    display: flex;
    flex-direction: column;
    gap: 12px;
    align-items: flex-start;
  }
  form :global(.field) {
    align-self: stretch;
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
