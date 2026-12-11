<script lang="ts">
  import { Button, Note } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import type { Live } from './live.svelte.ts';

  const p: { live: Live } = $props();
</script>

{#if p.live.paused}
  <!-- info (role=status), never "bad": role=alert is not allowed on the overview. -->
  <Note kind="info" icon="pause_circle">
    <span class="msg">{t('observe.live.paused')}</span>
    <Button variant="link" onclick={() => p.live.resume()}>{t('observe.live.resume')}</Button>
  </Note>
{/if}

<style>
  .msg {
    margin-right: var(--b-s2);
  }
</style>
