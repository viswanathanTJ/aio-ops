<script lang="ts">
  import type { Snippet } from 'svelte';
  import { Note } from '#lib/brand/index.ts';
  import { passkeyErrorName, passkeyRawName } from '#lib/auth/webauthn.ts';
  import { t } from '#lib/i18n/en.ts';

  let { error, mode, children }: { error: unknown; mode: 'register' | 'signin'; children?: Snippet } = $props();

  const kind = $derived(passkeyErrorName(error));
  const raw = $derived(passkeyRawName(error));
  const detail = $derived.by(() => {
    switch (kind) {
      case 'NotAllowedError':
        return t('access.passkey.detail.NotAllowedError');
      case 'AbortError':
        return t('access.passkey.detail.AbortError');
      case 'SecurityError':
        return t('access.passkey.detail.SecurityError');
      case 'NotSupportedError':
        return t('access.passkey.detail.NotSupportedError');
      case 'InvalidStateError':
        return mode === 'register'
          ? t('access.passkey.detail.InvalidStateError.register')
          : t('access.passkey.detail.InvalidStateError.signin');
      default:
        return t('access.passkey.detail.other', { name: raw });
    }
  });
</script>

<Note kind="bad">
  {#if children}<b>{@render children()}</b><br />{/if}
  {detail}
  <small class="raw">{t('access.passkey.detail.raw', { name: raw })}</small>
</Note>

<style>
  .raw {
    display: block;
    margin-top: var(--b-s1);
    font: 500 var(--b-t-xs) var(--b-mono);
    color: var(--b-ink-2);
  }
</style>
