<script lang="ts">
  import { goto } from '$app/navigation';
  import { resolve } from '$app/paths';
  import { api, ApiFailure, type components } from '#lib/api/client.ts';
  import { errorText } from '#lib/api/errors.ts';
  import { loadSession, session } from '#lib/auth/session.svelte.ts';
  import Banner from '#lib/components/Banner.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import InviteDialog from '#lib/components/InviteDialog.svelte';
  import UserRow from '#lib/components/UserRow.svelte';
  import UserSessionsDialog from '#lib/components/UserSessionsDialog.svelte';
  import { formatDateTime } from '#lib/format.ts';
  import { t, type MessageKey } from '#lib/i18n/en.ts';
  import { onMount } from 'svelte';

  type UserView = components['schemas']['UserView'];
  type InviteView = components['schemas']['InviteView'];
  type RoleName = components['schemas']['RoleName'];

  const isOwner = $derived(session.value?.user.role === 'owner');

  let users = $state<UserView[] | null>(null);
  let invites = $state<InviteView[] | null>(null);
  let loadFailed = $state(false);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);
  let busy = $state(false);
  let inviting = $state(false);
  let viewing = $state<UserView | null>(null);

  const reloadUsers = async () => {
    users = await api<UserView[]>('GET', '/api/users');
  };
  const reloadInvites = async () => {
    invites = await api<InviteView[]>('GET', '/api/invites');
  };

  onMount(() => {
    // Only owners manage users; anyone else is sent to the dashboard.
    if (!isOwner) {
      void goto(resolve('/(app)'));
      return;
    }
    Promise.all([reloadUsers(), reloadInvites()]).catch(() => (loadFailed = true));
  });

  /** One action: busy while it runs, any failure shown as text. Resolves to whether it succeeded. */
  async function run(action: () => Promise<void>): Promise<boolean> {
    busy = true;
    error = null;
    notice = null;
    try {
      await action();
      return true;
    } catch (e) {
      error = e instanceof ApiFailure ? errorText(e) : t('error.network');
      return false;
    } finally {
      busy = false;
    }
  }

  /**
   * Reloads both lists after a change that already went through. A failed reload is shown, but it
   * does not undo the change: the caller still reports success.
   */
  const refresh = () =>
    Promise.all([reloadUsers(), reloadInvites()]).then(
      () => undefined,
      () => {
        error = t('users.error.load');
      }
    );

  function changeRole(user: UserView, role: RoleName): Promise<boolean> {
    if (role === user.role) return Promise.resolve(true);
    return run(async () => {
      await api('PATCH', `/api/users/${encodeURIComponent(user.id)}`, { role });
      // Show the new role even if the reload below fails.
      if (users) users = users.map((u) => (u.id === user.id ? { ...u, role } : u));
      if (user.you) {
        // The server replaced this session: the CSRF token and the role may have changed.
        await loadSession();
        if (session.value?.user.role !== 'owner') {
          await goto(resolve('/(app)'));
          return;
        }
      }
      await refresh();
    });
  }

  const setDisabled = (user: UserView, disabled: boolean) =>
    run(async () => {
      await api('PATCH', `/api/users/${encodeURIComponent(user.id)}`, { disabled });
      await refresh();
    });

  const signOutEverywhere = (user: UserView) =>
    run(async () => {
      await api('DELETE', `/api/users/${encodeURIComponent(user.id)}/sessions`);
      notice = t('users.signedOut', { name: user.display_name });
      await refresh();
    });

  const removeUser = (user: UserView) =>
    run(async () => {
      await api('DELETE', `/api/users/${encodeURIComponent(user.id)}`);
      await refresh();
    });

  const revokeInvite = (invite: InviteView) =>
    run(async () => {
      await api('DELETE', `/api/invites/${encodeURIComponent(invite.id)}`);
      await refresh();
    });

  function afterSessionsDialog() {
    viewing = null;
    void refresh();
  }

  const statusKey = (status: string): MessageKey =>
    status === 'claimed'
      ? 'users.invites.status.claimed'
      : status === 'expired'
        ? 'users.invites.status.expired'
        : 'users.invites.status.pending';
  const roleKey = (role: string): MessageKey =>
    role === 'owner' ? 'users.role.owner' : role === 'operator' ? 'users.role.operator' : 'users.role.viewer';
</script>

{#if !isOwner}
  <!-- redirecting -->
{:else if loadFailed}
  <Banner kind="error" message={t('users.error.load')} />
{:else if !users || !invites}
  <p class="muted">{t('account.loading')}</p>
{:else}
  {#if error}<Banner kind="error" message={error} />{/if}
  {#if notice}<p class="notice" role="status">{notice}</p>{/if}

  <section class="card" aria-labelledby="members-title">
    <div class="card-head">
      <h2 id="members-title">{t('users.members.title')} · {users.length}</h2>
      <span class="spacer"></span>
      <button type="button" class="btn filled" onclick={() => (inviting = true)}>
        <Icon name="person_add" />{t('invite.open')}
      </button>
    </div>
    <div class="table-wrap">
      <table aria-label={t('users.members.list')}>
        <thead>
          <tr>
            <th scope="col">{t('users.col.user')}</th>
            <th scope="col">{t('users.col.email')}</th>
            <th scope="col">{t('users.col.role')}</th>
            <th scope="col">{t('users.col.methods')}</th>
            <th scope="col">{t('users.col.lastActive')}</th>
            <th scope="col">{t('users.col.sessions')}</th>
            <th scope="col">{t('users.col.status')}</th>
            <th scope="col"><span class="sr-only">{t('users.col.actions')}</span></th>
          </tr>
        </thead>
        <tbody>
          {#each users as user (user.id)}
            <UserRow
              {user}
              {busy}
              onrole={(role) => changeRole(user, role)}
              ondisabled={(d) => void setDisabled(user, d)}
              onsignout={() => void signOutEverywhere(user)}
              onremove={() => void removeUser(user)}
              onsessions={() => (viewing = user)}
            />
          {/each}
        </tbody>
      </table>
    </div>
  </section>

  <section class="card" aria-labelledby="invites-title">
    <div class="card-head"><h2 id="invites-title">{t('users.invites.title')}</h2></div>
    {#if invites.length === 0}
      <p class="muted">{t('users.invites.empty')}</p>
    {:else}
      <div class="table-wrap">
        <table aria-label={t('users.invites.list')}>
          <thead>
            <tr>
              <th scope="col">{t('users.invites.col.role')}</th>
              <th scope="col">{t('users.invites.col.email')}</th>
              <th scope="col">{t('users.invites.col.status')}</th>
              <th scope="col">{t('users.invites.col.expires')}</th>
              <th scope="col"><span class="sr-only">{t('users.col.actions')}</span></th>
            </tr>
          </thead>
          <tbody>
            {#each invites as invite (invite.id)}
              <tr>
                <td>{t(roleKey(invite.role))}</td>
                <td>{invite.email || t('users.invites.noEmail')}</td>
                <td><span class="tag">{t(statusKey(invite.status))}</span></td>
                <td>{formatDateTime(invite.expires_at)}</td>
                <td class="end">
                  <!-- An expired invite that was claimed still has a pending user; revoking frees the username. -->
                  <button
                    type="button"
                    class="btn text"
                    disabled={busy}
                    aria-label={t('users.invites.revoke.label', { who: invite.email || t(roleKey(invite.role)) })}
                    onclick={() => void revokeInvite(invite)}
                  >
                    {t('users.invites.revoke')}
                  </button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>

  {#if inviting}
    <InviteDialog oncreated={() => void reloadInvites().catch(() => undefined)} onclose={() => (inviting = false)} />
  {/if}
  {#if viewing}
    <UserSessionsDialog user={viewing} onclose={afterSessionsDialog} />
  {/if}
{/if}

<style>
  .spacer {
    flex: 1;
  }
  .table-wrap {
    overflow-x: auto;
    padding-bottom: 160px;
    margin-bottom: -160px;
  }
  table {
    width: 100%;
    border-collapse: collapse;
  }
  th {
    padding: 8px 16px;
    text-align: left;
    font-size: var(--fs-label);
    font-weight: 500;
    color: var(--on-surface-variant);
    border-bottom: 1px solid var(--outline-variant);
    white-space: nowrap;
  }
  td {
    padding: 12px 16px;
    border-bottom: 1px solid var(--outline-variant);
  }
  td.end {
    text-align: right;
  }
  .notice {
    margin: 0 0 12px;
  }
  .btn:disabled {
    opacity: 0.6;
    cursor: default;
  }
</style>
