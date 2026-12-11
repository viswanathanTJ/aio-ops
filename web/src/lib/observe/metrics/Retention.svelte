<script lang="ts">
  import { ApiFailure } from '#lib/api/client.ts';
  import { Button, Field, Note, toast } from '#lib/brand/index.ts';
  import Icon from '#lib/components/Icon.svelte';
  import { t } from '#lib/i18n/en.ts';
  import { getRetention, putRetention, type RetentionBody } from '../api.ts';

  type Name = keyof RetentionBody;
  const FIELDS: { name: Name; label: 'observe.retention.raw' | 'observe.retention.m1' | 'observe.retention.h1'; min: number; max: number }[] = [
    { name: 'raw_h', label: 'observe.retention.raw', min: 1, max: 72 },
    { name: 'm1_d', label: 'observe.retention.m1', min: 1, max: 30 },
    { name: 'h1_d', label: 'observe.retention.h1', min: 7, max: 730 }
  ];

  const uid = $props.id();
  let open = $state(false);
  let loaded = $state(false);
  let loadFailed = $state(false);
  let busy = $state(false);
  let failed = $state(false);
  /** The server's own words for a rejection that names no field. */
  let failedMsg = $state('');
  // `type="number"` binds a number, or null when the box is empty or not a number.
  let values = $state<Record<Name, number | null>>({ raw_h: null, m1_d: null, h1_d: null });
  let errors = $state<Partial<Record<Name, string>>>({});
  let started = false;

  /** The current windows are read once, the first time the card opens. */
  async function load(): Promise<void> {
    loadFailed = false;
    try {
      const r = await getRetention();
      values = { raw_h: r.raw_h, m1_d: r.m1_d, h1_d: r.h1_d };
      loaded = true;
    } catch {
      loadFailed = true;
      started = false; // reopening the card tries again
    }
  }

  function toggle(): void {
    open = !open;
    if (open && !started) {
      started = true;
      void load();
    }
  }

  const valid = (v: number | null, min: number, max: number): v is number =>
    v !== null && Number.isInteger(v) && v >= min && v <= max;

  function focusFirstInvalid(): void {
    queueMicrotask(() => document.getElementById(`${uid}-${FIELDS.find((f) => errors[f.name])?.name}`)?.focus());
  }

  async function save(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    if (busy || !loaded) return;
    failed = false;
    failedMsg = '';
    const next: Partial<Record<Name, string>> = {};
    for (const f of FIELDS) {
      if (!valid(values[f.name], f.min, f.max)) next[f.name] = t('observe.retention.range', { min: f.min, max: f.max });
    }
    errors = next;
    if (Object.keys(next).length) {
      focusFirstInvalid();
      return;
    }
    busy = true;
    try {
      await putRetention({ raw_h: values.raw_h!, m1_d: values.m1_d!, h1_d: values.h1_d! });
      toast(t('observe.retention.saved'));
    } catch (err) {
      // Cancelling the sudo dialog is not an error to report.
      if (err instanceof ApiFailure && err.code === 'sudo_required') return;
      if (err instanceof ApiFailure && (err.code === 'validation' || err.status === 400)) {
        // The server names the field it rejected in its message.
        const hit = FIELDS.find((f) => err.serverMessage.includes(f.name));
        if (hit) {
          errors = { [hit.name]: err.serverMessage };
          focusFirstInvalid();
        } else {
          failedMsg = err.serverMessage;
          failed = true;
        }
      } else {
        failed = true;
      }
    } finally {
      busy = false;
    }
  }
</script>

<section class="card" aria-labelledby="{uid}-title">
  <h2 class="head" id="{uid}-title">
    <button type="button" class="toggle" aria-expanded={open} aria-controls="{uid}-body" onclick={toggle}>
      <span>{t('observe.retention.title')}</span>
      {#if open}<Icon name="expand_less" />{:else}<Icon name="expand_more" />{/if}
    </button>
  </h2>
  {#if open}
    <div id="{uid}-body" class="body">
      {#if loadFailed}
        <p class="muted">{t('observe.retention.loadFailed')}</p>
      {:else if !loaded}
        <p class="muted">{t('observe.retention.loading')}</p>
      {:else}
        <form onsubmit={save} novalidate>
          {#each FIELDS as f (f.name)}
            <Field
              id="{uid}-{f.name}"
              label={t(f.label)}
              hint={t('observe.retention.hint', { min: f.min, max: f.max })}
              error={errors[f.name]}
            >
              <input
                id="{uid}-{f.name}"
                type="number"
                inputmode="numeric"
                autocomplete="off"
                enterkeyhint="done"
                min={f.min}
                max={f.max}
                step="1"
                bind:value={values[f.name]}
              />
            </Field>
          {/each}
          {#if failed}<Note kind="bad" icon="error">{failedMsg || t('observe.retention.failed')}</Note>{/if}
          <div class="actions"><Button type="submit" {busy}>{t('observe.retention.save')}</Button></div>
        </form>
      {/if}
    </div>
  {/if}
</section>

<style>
  .head {
    margin: 0;
  }
  .toggle {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    min-height: 44px;
    padding: 0;
    border: 0;
    background: transparent;
    color: inherit;
    font: inherit;
    cursor: pointer;
  }
  .toggle:focus-visible {
    outline: 2px solid var(--b-accent);
    outline-offset: 2px;
  }
  .body {
    margin-top: var(--b-s3);
  }
  form {
    display: flex;
    flex-direction: column;
    gap: var(--b-s4);
    max-width: 420px;
  }
  .actions {
    display: flex;
  }
</style>
