<script lang="ts">
  import { Note } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import { getStatus, type VaultStatus } from '#lib/vault/api.ts';
  import SecretsDialog from '#lib/vault/SecretsDialog.svelte';
  import VaultBanner from '#lib/vault/VaultBanner.svelte';
  import { onMount } from 'svelte';

  let status = $state<VaultStatus | null>(null);
  let loadFailed = $state(false);

  async function load() {
    try {
      status = await getStatus();
      loadFailed = false;
    } catch {
      loadFailed = true;
    }
  }

  onMount(() => void load());

  /** Secrets can be saved once the Vault is unlocked and its recovery kit is downloaded. */
  const ready = $derived(status?.state === 'unlocked');
</script>

<section aria-labelledby="vault-title">
  <h2 id="vault-title" class="sr-only">{t('vault.title')}</h2>

  {#if loadFailed}
    <Note kind="bad">{t('vault.loadFailed')}</Note>
  {:else if !status}
    <p class="muted" role="status">{t('vault.loading')}</p>
  {:else}
    <VaultBanner {status} onchange={() => void load()} />
    <div class="empty">
      <h3>{t('vault.empty.title')}</h3>
      <p class="muted">{ready ? t('vault.empty.body') : t('vault.empty.blocked')}</p>
    </div>
  {/if}
</section>

<!-- The step-up dialog comes last in the DOM. -->
<SecretsDialog />

<style>
  section {
    display: flex;
    flex-direction: column;
    gap: var(--b-s4);
  }
  .empty {
    padding: var(--b-s6) var(--b-s4);
    text-align: center;
  }
  h3 {
    margin: 0 0 var(--b-s2);
    font-size: var(--b-t-lg);
    font-weight: 500;
  }
  .empty p {
    margin: 0;
  }
</style>
