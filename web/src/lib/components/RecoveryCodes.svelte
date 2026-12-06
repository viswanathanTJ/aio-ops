<script lang="ts">
  import { t } from '#lib/i18n/en.ts';

  let { codes, onsaved }: { codes: string[]; onsaved: () => void } = $props();

  let saved = $state(false);
</script>

<div class="codes-box">
  <p class="muted">{t('recovery.hint')}</p>
  <ul class="codes mono" aria-label={t('recovery.list')}>
    {#each codes as code (code)}
      <li>{code}</li>
    {/each}
  </ul>
  <label class="ack">
    <input type="checkbox" bind:checked={saved} />
    {t('recovery.saved')}
  </label>
  <button type="button" class="btn filled" disabled={!saved} onclick={onsaved}>{t('recovery.continue')}</button>
</div>

<style>
  .codes-box {
    display: flex;
    flex-direction: column;
    gap: 16px;
    align-items: flex-start;
  }
  p {
    margin: 0;
  }
  .codes {
    align-self: stretch;
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px 16px;
    margin: 0;
    padding: 16px;
    list-style: none;
    border-radius: var(--r-m);
    background: var(--surface-c-low);
    font-size: 15px;
    letter-spacing: 0.04em;
    user-select: all;
  }
  .ack {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: var(--fs-title);
  }
  .ack input {
    width: 20px;
    height: 20px;
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
