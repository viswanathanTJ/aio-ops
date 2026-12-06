/** Hands `blob` to the browser as a file download. Uses an object URL: no inline script is needed. */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.hidden = true;
  document.body.append(a);
  a.click();
  a.remove();
  // The click has started the download; release the URL once the browser has taken it.
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
