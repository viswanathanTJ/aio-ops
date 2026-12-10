<script lang="ts">
  import { Button, Chip, Field, OptionGroup } from '#lib/brand/index.ts';
  import { t } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';
  import {
    applyImport,
    previewImport,
    previewImportFile,
    vaultErrorText,
    type VaultImportPreview,
    type VaultProjectDetail
  } from './api.ts';
  import { withSecrets } from './stepup.svelte.ts';

  const p: {
    project: Pick<VaultProjectDetail, 'slug' | 'environments'>;
    role: string;
    onclose: () => void;
    onimported: (message: string) => void;
  } = $props();

  let dialog: HTMLDialogElement;
  let source = $state<'paste' | 'upload'>('paste');
  let text = $state('');
  let file = $state<File | null>(null);
  let rows = $state([{ prefix: '', env: '' }]);
  let preview = $state<VaultImportPreview | null>(null);
  let busy = $state(false);
  let applying = $state(false);
  let error = $state<string | null>(null);

  const id = $props.id();
  const titleId = `${id}-title`;
  const envListId = `${id}-envs`;

  onMount(() => dialog.showModal());

  // Literal `icon:` values keep these in the icon subset.
  const icons = { remove: { icon: 'close' }, add: { icon: 'add' } } as const;

  const sourceOptions = [
    { value: 'paste' as const, title: t('vault.import.paste') },
    { value: 'upload' as const, title: t('vault.import.upload') }
  ];

  const prefixMap = $derived(
    Object.fromEntries(rows.filter((r) => r.prefix.trim() && r.env.trim()).map((r) => [r.prefix.trim(), r.env.trim()]))
  );
  const hasInput = $derived(source === 'paste' ? text.trim() !== '' : file !== null);
  const changes = $derived(preview?.items.filter((i) => i.op !== 'same').length ?? 0);
  const canApply = $derived(preview !== null && changes > 0 && preview.unknown_envs.length === 0);

  // Any change to the input makes the old preview stale.
  const stale = () => {
    preview = null;
    error = null;
  };

  async function runPreview() {
    if (busy || !hasInput) return;
    busy = true;
    error = null;
    preview = null;
    try {
      preview =
        source === 'paste'
          ? await withSecrets(() => previewImport(p.project.slug, text, prefixMap))
          : await withSecrets(() => previewImportFile(p.project.slug, file as File, prefixMap));
    } catch (e) {
      error = vaultErrorText(e);
    } finally {
      busy = false;
    }
  }

  async function apply() {
    if (!preview || !canApply || applying) return;
    applying = true;
    error = null;
    try {
      const done = await withSecrets(() => applyImport(p.project.slug, (preview as VaultImportPreview).preview_id));
      text = '';
      file = null;
      const summary = t('vault.import.done', { added: done.added, changed: done.changed, same: done.same });
      const skipped = done.skipped_keys.length > 0 ? ` ${t('vault.import.skipped', { keys: done.skipped_keys.join(', ') })}` : '';
      p.onimported(summary + skipped);
      dialog.close();
    } catch (e) {
      error = vaultErrorText(e);
    } finally {
      applying = false;
    }
  }

  // The pasted text never outlives the dialog.
  function closed() {
    text = '';
    file = null;
    preview = null;
    p.onclose();
  }

  const layerName = (env: string | null | undefined) => (env == null ? t('vault.import.shared') : env);
  const opLabel = (op: string) =>
    op === 'add' ? t('vault.import.op.add') : op === 'change' ? t('vault.import.op.change') : t('vault.import.op.same');
</script>

<dialog class="modal" bind:this={dialog} aria-labelledby={titleId} onclose={closed}>
  <h2 id={titleId}>{t('vault.import.title')}</h2>

  <OptionGroup label={t('vault.import.source')} options={sourceOptions} bind:value={source} />

  {#if source === 'paste'}
    <Field id="{id}-text" label={t('vault.import.pasteLabel')}>
      <textarea
        id="{id}-text"
        class="mono"
        rows="5"
        autocomplete="off"
        autocapitalize="off"
        spellcheck="false"
        inputmode="text"
        enterkeyhint="enter"
        placeholder={t('vault.import.pastePlaceholder')}
        bind:value={text}
        oninput={stale}
      ></textarea>
    </Field>
  {:else}
    <Field id="{id}-file" label={t('vault.import.fileLabel')}>
      <input
        id="{id}-file"
        type="file"
        accept=".env,text/plain"
        onchange={(e) => {
          file = e.currentTarget.files?.[0] ?? null;
          stale();
        }}
      />
    </Field>
  {/if}

  <fieldset>
    <legend>{t('vault.import.prefixes')}</legend>
    <datalist id={envListId}>
      {#each p.project.environments as env (env)}<option value={env}></option>{/each}
    </datalist>
    {#each rows as row, i (i)}
      <div class="prefix">
        <input
          class="mono"
          type="text"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          inputmode="text"
          enterkeyhint="next"
          placeholder="PRE_"
          aria-label="{t('vault.import.prefix')} {i + 1}"
          bind:value={row.prefix}
          oninput={stale}
        />
        <input
          class="mono"
          type="text"
          list={envListId}
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          inputmode="text"
          enterkeyhint="done"
          placeholder="pre"
          aria-label="{t('vault.import.prefixEnv')} {i + 1}"
          bind:value={row.env}
          oninput={stale}
        />
        {#if rows.length > 1}
          <Button
            variant="link"
            icon={icons.remove.icon}
            onclick={() => {
              rows.splice(i, 1);
              stale();
            }}><span class="sr-only">{t('vault.import.prefixRemove', { n: i + 1 })}</span></Button>
        {/if}
      </div>
    {/each}
    <Button variant="link" icon={icons.add.icon} onclick={() => rows.push({ prefix: '', env: '' })}>{t('vault.import.prefixAdd')}</Button>
  </fieldset>

  <div class="previewbtn">
    <Button variant="ghost" {busy} disabled={!hasInput} onclick={runPreview}>{t('vault.import.preview')}</Button>
  </div>

  {#if error}<p class="err" role="alert">{error}</p>{/if}

  {#if preview}
    <section aria-label={t('vault.import.previewTitle')}>
      {#if preview.refused_lines.length > 0}
        <p class="warn">{t('vault.import.refusedLines', { lines: preview.refused_lines.join(', ') })}</p>
      {/if}
      {#each preview.refused_keys as r (r.key + r.line)}
        <p class="warn">{t('vault.import.refusedKeys', { key: r.key, line: r.line })}</p>
      {/each}
      {#if preview.duplicates.length > 0}
        <p class="warn">{t('vault.import.duplicates', { keys: preview.duplicates.join(', ') })}</p>
      {/if}
      {#if preview.unknown_envs.length > 0}
        <p class="warn">{t('vault.import.unknownEnvs', { envs: preview.unknown_envs.join(', ') })}</p>
      {/if}
      {#if preview.items.length === 0}
        <p class="muted">{t('vault.import.nothing')}</p>
      {:else}
        <div class="table-wrap">
          <table aria-label={t('vault.import.previewTitle')}>
            <thead>
              <tr>
                <th scope="col">{t('vault.import.colKey')}</th>
                <th scope="col">{t('vault.import.colClass')}</th>
                <th scope="col">{t('vault.import.colGoes')}</th>
              </tr>
            </thead>
            <tbody>
              {#each preview.items as item (`${item.key}/${item.env ?? ''}/${item.line}`)}
                <tr>
                  <td>
                    <span class="mono">{item.key}</span>
                    {#if item.new_key}<Chip>{t('vault.import.newKey')}</Chip>{/if}
                  </td>
                  <td>
                    {item.kind === 'secret' ? t('vault.chip.secret') : t('vault.chip.plain')} ·
                    {item.exposure === 'public' ? t('vault.chip.public') : t('vault.chip.serverOnly')}
                  </td>
                  <td>{layerName(item.env)} · <Chip>{opLabel(item.op)}</Chip></td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        <p class="muted note">{t('vault.import.note')}</p>
      {/if}
    </section>
  {/if}

  <p class="muted note">{t('vault.import.untouched')}</p>

  <div class="actions">
    <Button variant="ghost" onclick={() => dialog.close()}>{t('vault.import.cancel')}</Button>
    <Button busy={applying} disabled={!canApply} onclick={apply}>{t('vault.import.go')}</Button>
  </div>
</dialog>

<style>
  dialog.modal {
    width: min(620px, calc(100vw - 32px));
  }
  fieldset {
    display: flex;
    flex-direction: column;
    gap: var(--b-s2);
    margin: 0;
    padding: 0;
    border: 0;
  }
  legend {
    padding: 0;
    margin-bottom: var(--b-s2);
    font-size: var(--b-t-sm);
    font-weight: 500;
    color: var(--b-ink-2);
  }
  .prefix {
    display: grid;
    grid-template-columns: 1fr 1fr auto;
    gap: var(--b-s2);
    align-items: center;
  }
  .prefix input {
    height: var(--b-h);
    min-width: 0;
    box-sizing: border-box;
    border-radius: var(--b-r-ctl);
    border: 1px solid var(--b-line);
    background: var(--b-card-2);
    color: var(--b-ink);
    padding: 0 var(--b-s3);
    font-size: 16px;
  }
  .prefix input:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
  .previewbtn {
    max-width: 200px;
  }
  .err {
    margin: 0;
    color: var(--b-err);
    font-size: var(--b-t-sm);
  }
  .warn {
    margin: 0 0 var(--b-s2);
    font-size: var(--b-t-sm);
    color: var(--b-warn);
  }
  section {
    display: flex;
    flex-direction: column;
    gap: var(--b-s2);
  }
  .table-wrap {
    max-height: 30vh;
    overflow: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--b-t-sm);
  }
  th {
    text-align: left;
    font-weight: 500;
    color: var(--b-ink-2);
    padding: var(--b-s2);
  }
  td {
    padding: var(--b-s2);
    border-top: 1px solid var(--b-line);
  }
  .note {
    margin: 0;
    font-size: var(--b-t-xs);
  }
  .actions :global(.b-btn) {
    flex: 1;
  }
</style>
