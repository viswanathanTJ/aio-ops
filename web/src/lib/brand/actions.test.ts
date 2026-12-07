import { afterEach, describe, expect, it, vi } from 'vitest';
import { autoStackTables, copyId, stackTable } from './actions.ts';
import { toasts } from './toast.svelte.ts';
import { en } from '#lib/i18n/en.ts';

function make(cls = ''): HTMLTableElement {
  document.body.innerHTML = `<table class="${cls}"><thead><tr>
    <th scope="col"><span class="sr-only">Icon</span></th><th scope="col">Name</th><th scope="col"> Role </th></tr></thead>
    <tbody><tr><td>i</td><td>Ann</td><td>owner</td></tr></tbody></table>`;
  return document.querySelector('table')!;
}
const cells = (t: HTMLTableElement) => Array.from(t.tBodies[0].rows[0].cells);
const tick = () => new Promise((r) => setTimeout(r, 0));

afterEach(() => {
  document.body.innerHTML = '';
});

describe('stackTable', () => {
  it('stack_table_copies_headers_to_cells', () => {
    const t = make();
    stackTable(t);
    expect(cells(t).map((c) => c.getAttribute('data-label'))).toEqual(['', 'Name', 'Role']);
  });

  it('stack_table_updates_added_rows', async () => {
    const t = make();
    const a = stackTable(t);
    t.tBodies[0].insertAdjacentHTML('beforeend', '<tr><td>x</td><td>Bob</td><td>admin</td></tr>');
    await tick();
    expect(t.tBodies[0].rows[1].cells[1].getAttribute('data-label')).toBe('Name');
    a?.destroy?.();
  });

  it('stack_table_skips_tbl_scroll', () => {
    const t = make('tbl-scroll');
    stackTable(t);
    expect(cells(t)[1].hasAttribute('data-label')).toBe(false);
  });

  it('stack_table_marks_untitled_first_column_lead', () => {
    const t = make();
    stackTable(t);
    const c = cells(t);
    expect(c[0].hasAttribute('data-lead')).toBe(true);
    expect(c[1].hasAttribute('data-lead')).toBe(false);
  });

  it('stack_table_sets_aria_roles', () => {
    const t = make();
    t.tBodies[0].rows[0].setAttribute('role', 'presentation');
    stackTable(t);
    expect(t.getAttribute('role')).toBe('table');
    expect(t.tHead!.getAttribute('role')).toBe('rowgroup');
    expect(t.tBodies[0].getAttribute('role')).toBe('rowgroup');
    expect(t.tHead!.rows[0].cells[1].getAttribute('role')).toBe('columnheader');
    expect(cells(t)[1].getAttribute('role')).toBe('cell');
    expect(t.tBodies[0].rows[0].getAttribute('role')).toBe('presentation');
  });

  it('stack_table_colspan_row_gets_no_label_or_lead', () => {
    const t = make();
    t.tBodies[0].insertAdjacentHTML('beforeend', '<tr class="detail"><td></td><td colspan="2">facts</td></tr>');
    stackTable(t);
    const [empty, wide] = Array.from(t.tBodies[0].rows[1].cells);
    expect(wide.getAttribute('data-label')).toBe('');
    expect(empty.hasAttribute('data-lead')).toBe(false);
    expect(cells(t)[0].hasAttribute('data-lead')).toBe(true);
  });

  it('auto_stack_tables_handles_late_tables', async () => {
    const root = document.createElement('main');
    document.body.append(root);
    const a = autoStackTables(root);
    root.innerHTML = `<table><thead><tr><th scope="col">Name</th></tr></thead><tbody><tr><td>Ann</td></tr></tbody></table>`;
    await tick();
    expect(root.querySelector('td')!.getAttribute('data-label')).toBe('Name');
    a?.destroy?.();
  });
});

describe('copyId', () => {
  it('copy_id_button_copies_value', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });
    const el = document.createElement('code');
    el.textContent = 'abc-123';
    document.body.append(el);
    copyId(el);
    const b = el.querySelector<HTMLButtonElement>('button.copy-id')!;
    expect(b.getAttribute('aria-label')).toBe('Copy');
    b.click();
    await tick();
    expect(writeText).toHaveBeenCalledWith('abc-123');
    expect(toasts.current?.msg).toBe('Copied');
  });

  it('copy_id_failure_toasts_copy_failed', async () => {
    const writeText = vi.fn().mockRejectedValue(new Error('denied'));
    Object.assign(navigator, { clipboard: { writeText } });
    const el = document.createElement('code');
    el.textContent = 'abc-123';
    document.body.append(el);
    copyId(el);
    el.querySelector<HTMLButtonElement>('button.copy-id')!.click();
    await vi.waitFor(() => expect(toasts.current?.msg).toBe(en['access.brand.copyFailed']));
    expect(writeText).toHaveBeenCalledWith('abc-123');
  });

  it('copy_id_destroy_removes_button', () => {
    const el = document.createElement('code');
    el.textContent = 'abc-123';
    const a = copyId(el, 'v');
    expect(el.classList.contains('copy-id-host')).toBe(true);
    a?.destroy?.();
    expect(el.querySelector('button')).toBeNull();
    expect(el.classList.contains('copy-id-host')).toBe(false);
    expect(el.innerHTML).toBe('abc-123');
  });
});
