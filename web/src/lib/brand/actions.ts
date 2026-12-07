import type { ActionReturn } from 'svelte/action';
import { t } from '#lib/i18n/en.ts';
import { toast } from './toast.svelte.ts';

/** Header text a sighted user sees: sr-only spans do not count. */
function visibleText(th: Element): string {
  const clone = th.cloneNode(true) as Element;
  for (const hidden of clone.querySelectorAll('.sr-only')) hidden.remove();
  return (clone.textContent ?? '').trim();
}

function setRole(el: Element, role: string): void {
  if (!el.hasAttribute('role')) el.setAttribute('role', role);
}

/**
 * Copies header text into `data-label` on the matching body cells so CSS can render each row as a
 * card at phone widths. Sets attributes only (never watched), so the observer cannot loop.
 * Explicit ARIA roles keep table semantics when CSS changes `display`.
 */
export function stackTable(table: HTMLTableElement): ActionReturn {
  if (table.classList.contains('tbl-scroll')) return {};

  const apply = (): void => {
    const headRow = table.tHead?.rows[0];
    const labels = headRow ? Array.from(headRow.cells, visibleText) : [];
    const leadFirst = labels.length > 0 && labels[0] === '';

    setRole(table, 'table');
    for (const g of table.querySelectorAll('thead, tbody, tfoot')) setRole(g, 'rowgroup');
    for (const r of table.rows) setRole(r, 'row');
    for (const th of table.querySelectorAll('th')) {
      if (th.getAttribute('scope') === 'col') setRole(th, 'columnheader');
    }

    for (const body of table.tBodies) {
      for (const row of body.rows) {
        const aligned = row.cells.length === labels.length;
        let col = 0;
        for (const cell of Array.from(row.cells)) {
          if (cell.tagName === 'TD') setRole(cell, 'cell');
          const spans = cell.colSpan > 1;
          cell.setAttribute('data-label', spans ? '' : (labels[col] ?? ''));
          const hasContent = cell.childElementCount > 0 || (cell.textContent ?? '').trim() !== '';
          if (col === 0 && leadFirst && aligned && !spans && hasContent) {
            cell.setAttribute('data-lead', '');
          } else {
            cell.removeAttribute('data-lead');
          }
          col += cell.colSpan;
        }
      }
    }
  };

  apply();
  const observer = new MutationObserver(apply);
  observer.observe(table, { childList: true, subtree: true });
  return { destroy: () => observer.disconnect() };
}

/** Applies `stackTable` to every table under `root`, including ones added later. */
export function autoStackTables(root: HTMLElement): ActionReturn {
  const attached = new Map<HTMLTableElement, ActionReturn>();

  const scan = (): void => {
    for (const [table, action] of attached) {
      if (!root.contains(table)) {
        action?.destroy?.();
        attached.delete(table);
      }
    }
    for (const table of root.querySelectorAll('table')) {
      if (table.classList.contains('tbl-scroll') || attached.has(table)) continue;
      attached.set(table, stackTable(table) ?? {});
    }
  };

  scan();
  const observer = new MutationObserver(scan);
  observer.observe(root, { childList: true, subtree: true });
  return {
    destroy: () => {
      observer.disconnect();
      for (const action of attached.values()) action?.destroy?.();
      attached.clear();
    }
  };
}

/** Truncates a long identifier with an ellipsis and adds a 44px copy button (phones only, via CSS). */
export function copyId(el: HTMLElement, value?: string): ActionReturn {
  const text = document.createElement('span');
  text.className = 'copy-id-text';
  while (el.firstChild) text.append(el.firstChild);

  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'copy-id';
  button.setAttribute('aria-label', t('access.brand.copy'));
  const icon = document.createElement('span');
  icon.className = 'ms';
  icon.setAttribute('aria-hidden', 'true');
  icon.textContent = 'content_copy';
  button.append(icon);

  const onClick = async (): Promise<void> => {
    try {
      await navigator.clipboard.writeText(value ?? text.textContent ?? '');
    } catch {
      // Clipboard denied or unavailable: say so, so the user knows to copy by hand.
      toast(t('access.brand.copyFailed'));
      return;
    }
    toast(t('access.brand.copied'));
  };
  button.addEventListener('click', onClick);

  el.classList.add('copy-id-host');
  el.append(text, button);

  return {
    update: (v?: string) => {
      value = v;
    },
    destroy: () => {
      button.removeEventListener('click', onClick);
      button.remove();
      while (text.firstChild) el.insertBefore(text.firstChild, text);
      text.remove();
      el.classList.remove('copy-id-host');
    }
  };
}
