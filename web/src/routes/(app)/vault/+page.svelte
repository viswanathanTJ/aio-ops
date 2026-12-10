<script lang="ts">
  import { Button, Note, toast } from '#lib/brand/index.ts';
  import Icon from '#lib/components/Icon.svelte';
  import { session } from '#lib/auth/session.svelte.ts';
  import { t } from '#lib/i18n/en.ts';
  import {
    getProject,
    getStatus,
    listKeys,
    listProjects,
    SHARED,
    type VaultKeyView,
    type VaultProjectDetail,
    type VaultProjectSummary,
    type VaultStatus
  } from '#lib/vault/api.ts';
  import AddSecretDialog from '#lib/vault/AddSecretDialog.svelte';
  import HistoryDrawer from '#lib/vault/HistoryDrawer.svelte';
  import ImportDialog from '#lib/vault/ImportDialog.svelte';
  import KeyTable from '#lib/vault/KeyTable.svelte';
  import LockPanel from '#lib/vault/LockPanel.svelte';
  import ProjectPicker from '#lib/vault/ProjectPicker.svelte';
  import SecretsDialog from '#lib/vault/SecretsDialog.svelte';
  import SystemCredentials from '#lib/vault/SystemCredentials.svelte';
  import VaultBanner from '#lib/vault/VaultBanner.svelte';
  import { mayRestore } from '#lib/vault/util.ts';
  import { onMount } from 'svelte';

  let status = $state<VaultStatus | null>(null);
  let loadFailed = $state(false);
  let projects = $state<VaultProjectSummary[]>([]);
  let slug = $state('');
  let project = $state<VaultProjectDetail | null>(null);
  let keys = $state<VaultKeyView[]>([]);
  let keysFailed = $state(false);
  let query = $state('');
  let dialog = $state<'add' | 'replace' | 'import' | 'lock' | null>(null);
  let target = $state<VaultKeyView | null>(null);
  let history = $state<VaultKeyView | null>(null);

  const role = $derived(session.value?.user.role ?? 'viewer');
  const isOwner = $derived(role === 'owner');
  const mayWrite = $derived(role === 'owner' || role === 'operator');
  /** Secrets can be saved once the Vault is unlocked and its recovery kit is downloaded. */
  const ready = $derived(status?.state === 'unlocked');
  /** Projects can be read once the Vault key is there, even before the kit is downloaded. */
  const readable = $derived(status?.state === 'unlocked' || status?.state === 'needs_recovery_kit');

  // Literal `icon:` values keep these in the icon subset.
  const icons = { import: { icon: 'upload_file' }, add: { icon: 'add' } } as const;

  async function load() {
    try {
      status = await getStatus();
      loadFailed = false;
    } catch {
      loadFailed = true;
      return;
    }
    if (!readable) return;
    try {
      projects = await listProjects();
      // Setting `slug` triggers the one key load (the effect below).
      if (!projects.some((pr) => pr.slug === slug)) slug = projects[0]?.slug ?? '';
    } catch {
      keysFailed = true;
    }
  }

  async function loadProject() {
    if (!slug) {
      project = null;
      keys = [];
      return;
    }
    const current = slug;
    try {
      const [detail, list] = await Promise.all([getProject(current), listKeys(current)]);
      if (current !== slug) return;
      project = detail;
      keys = list;
      keysFailed = false;
    } catch {
      keysFailed = true;
    }
  }

  onMount(() => void load());

  $effect(() => {
    // Picking another app loads its keys.
    void slug;
    if (readable) void loadProject();
  });

  function closeDialog() {
    dialog = null;
    target = null;
  }

  function saved(message: string) {
    toast(message);
    void loadProject();
  }

  const layersOf = $derived([SHARED, ...(project?.environments ?? [])]);
  const firstLayer = (k: VaultKeyView) => {
    const l = k.layers[0];
    return l ? (l.env ?? SHARED) : SHARED;
  };

  const chipText = $derived(
    status?.state === 'unlocked'
      ? t('vault.lock.unlocked')
      : status?.state === 'sealed'
        ? t('vault.lock.sealed')
        : status?.state === 'needs_recovery_kit'
          ? t('vault.lock.kit')
          : t('vault.lock.notSetUp')
  );
</script>

<section aria-labelledby="vault-title">
  <h2 id="vault-title" class="sr-only">{t('vault.title')}</h2>

  {#if loadFailed && !status}
    <Note kind="bad">{t('vault.loadFailed')}</Note>
  {:else if !status}
    <p class="muted" role="status">{t('vault.loading')}</p>
  {:else}
    <!-- A failed reload keeps the banner (and the kit confirmation inside it). -->
    <VaultBanner {status} onchange={() => void load()} />
    {#if loadFailed}<Note kind="bad">{t('vault.loadFailed')}</Note>{/if}

    <div class="bar">
      {#if projects.length > 0}
        <div class="picker"><ProjectPicker {projects} bind:value={slug} /></div>
        <div class="search">
          <label class="sr-only" for="vault-search">{t('vault.bar.search')}</label>
          <input
            id="vault-search"
            type="search"
            inputmode="search"
            autocomplete="off"
            enterkeyhint="search"
            placeholder={t('vault.bar.search')}
            bind:value={query}
          />
        </div>
      {/if}
      <div class="grow"></div>
      <button type="button" class="lock" onclick={() => (dialog = 'lock')} aria-haspopup="dialog">
        {#if ready}<Icon name="lock_open" />{:else}<Icon name="lock" />{/if}
        <span class="sr-only">{t('vault.lock.open')}: </span>{chipText}
      </button>
      {#if project && mayWrite}
        <div class="act">
          <Button variant="ghost" icon={icons.import.icon} disabled={!ready} onclick={() => (dialog = 'import')}
            >{t('vault.bar.import')}</Button>
        </div>
      {/if}
      {#if project && isOwner}
        <div class="act">
          <Button icon={icons.add.icon} disabled={!ready} onclick={() => (dialog = 'add')}>{t('vault.bar.add')}</Button>
        </div>
      {/if}
    </div>

    {#if keysFailed}
      <Note kind="bad">{t('vault.keysLoadFailed')}</Note>
    {:else if readable && projects.length === 0}
      <div class="empty">
        <h3>{t('vault.empty.title')}</h3>
        <p class="muted">{ready ? t('vault.empty.body') : t('vault.empty.blocked')}</p>
      </div>
    {:else if !readable}
      <div class="empty">
        <h3>{t('vault.empty.title')}</h3>
        <p class="muted">{t('vault.empty.blocked')}</p>
      </div>
    {:else if project}
      <KeyTable
        {keys}
        envs={project.environments}
        project={project.slug}
        {role}
        canWrite={ready}
        {query}
        onhistory={(k) => (history = k)}
        onreplace={(k) => {
          target = k;
          dialog = 'replace';
        }}
      />
    {/if}

    {#if mayWrite}
      <SystemCredentials onStub={status.system_on_stub} />
    {/if}

    <p class="muted foot">{t('vault.footer.redaction')}</p>

    {#if dialog === 'lock'}
      <LockPanel {status} onclose={closeDialog} />
    {:else if dialog === 'add' && project}
      <AddSecretDialog {project} {role} onclose={closeDialog} onsaved={saved} />
    {:else if dialog === 'replace' && project && target}
      <AddSecretDialog {project} {role} existing={target} onclose={closeDialog} onsaved={saved} />
    {:else if dialog === 'import' && project}
      <ImportDialog {project} {role} onclose={closeDialog} onimported={saved} />
    {/if}
    {#if history && project}
      <HistoryDrawer
        project={project.slug}
        keyName={history.name}
        layers={layersOf}
        initialLayer={firstLayer(history)}
        canRestore={(layer) => mayRestore(role, history!.kind, layer, project!.policy.operator_write_envs, ready)}
        onclose={() => (history = null)}
        onrestored={saved}
      />
    {/if}
  {/if}
</section>

<!-- The step-up dialog comes last in the DOM, so it opens on top of any other dialog. -->
<SecretsDialog />

<style>
  section {
    display: flex;
    flex-direction: column;
    gap: var(--b-s4);
  }
  .bar {
    display: flex;
    align-items: flex-end;
    flex-wrap: wrap;
    gap: var(--b-s3);
  }
  .grow {
    flex: 1;
  }
  .picker {
    min-width: 220px;
  }
  .search {
    min-width: 200px;
  }
  .search input {
    height: var(--b-h);
    width: 100%;
    box-sizing: border-box;
    padding: 0 var(--b-s4);
    border-radius: var(--b-r-ctl);
    border: 1px solid var(--b-line);
    background: var(--b-card-2);
    color: var(--b-ink);
    font: var(--b-t-md) var(--b-font);
    font-size: 16px;
  }
  .search input:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
  .lock {
    display: inline-flex;
    align-items: center;
    gap: var(--b-s2);
    min-height: 44px;
    padding: 0 var(--b-s4);
    border-radius: var(--b-r-pill);
    border: 1px solid var(--b-line);
    background: transparent;
    color: var(--b-ink);
    font: 500 var(--b-t-sm) var(--b-font);
    cursor: pointer;
  }
  .lock:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
  .act {
    min-width: 10em;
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
  .foot {
    margin: 0;
    font-size: var(--b-t-xs);
  }
  @media (max-width: 760px) {
    .picker,
    .search,
    .act {
      flex: 1 1 100%;
    }
  }
</style>
