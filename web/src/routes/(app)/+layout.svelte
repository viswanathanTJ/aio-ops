<script lang="ts">
  import { goto } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { page } from '$app/state';
  import { api, ApiFailure } from '#lib/api/client.ts';
  import { clearSession, loadSession, session } from '#lib/auth/session.svelte.ts';
  import Banner from '#lib/components/Banner.svelte';
  import AppShell from '#lib/components/AppShell.svelte';
  import SudoDialog from '#lib/components/SudoDialog.svelte';
  import { health, loadHealth } from '#lib/health.svelte.ts';
  import { t } from '#lib/i18n/en.ts';
  import type { Snippet } from 'svelte';
  import { onMount } from 'svelte';

  let { children }: { children: Snippet } = $props();

  const title = $derived(typeof page.data.title === 'string' ? page.data.title : t('app.name'));

  const SESSION_CHECK_MS = 3_000;

  let unreachable = $state(false);

  // Nothing of the app renders before the session has loaded; signed-out visitors go to /signin.
  onMount(() => {
    void (async () => {
      try {
        if (!session.loaded) await loadSession();
      } catch {
        unreachable = true;
        return;
      }
      if (!session.value) await goto(resolve('/(public)/signin'));
    })();
    const timer = setInterval(loadHealth, 15_000);
    const sessionTimer = setInterval(checkSession, SESSION_CHECK_MS);
    return () => {
      clearInterval(timer);
      clearInterval(sessionTimer);
    };
  });

  // A session signed out from another browser must stop working here within a few seconds.
  async function checkSession() {
    if (!session.value) return;
    try {
      // Only the answer's status matters: the store keeps its CSRF token, which a sudo step-up may have just renewed.
      await api('GET', '/api/session');
    } catch (e) {
      if (e instanceof ApiFailure && e.status === 401) {
        clearSession();
        await goto(resolve('/(public)/signin'));
      }
    }
  }
</script>

{#if unreachable}
  <Banner kind="error" message={t('dashboard.unreachable')} />
{:else if session.loaded && session.value}
  <AppShell {title} agentStatus={health.value?.agent ?? null}>
    {@render children()}
  </AppShell>
  <SudoDialog />
{/if}
