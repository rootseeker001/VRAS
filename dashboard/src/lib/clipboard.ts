/**
 * Copy text to the clipboard. Returns true if it worked.
 *
 * `navigator.clipboard` only exists in secure contexts and can be refused by the browser or by an
 * embedding page, so on failure this falls back to the old textarea + execCommand route. The
 * textarea is added inside `host` (e.g. the open dialog) so a focus trap cannot swallow it.
 */
export async function copyText(
  text: string,
  host?: HTMLElement | null,
): Promise<boolean> {
  try {
    if (
      typeof navigator !== "undefined" &&
      navigator.clipboard?.writeText &&
      window.isSecureContext !== false
    ) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fall through to the textarea route
  }
  const parent = host ?? document.body;
  const previous =
    document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.setAttribute("aria-hidden", "true");
  area.style.cssText =
    "position:fixed;top:0;left:0;width:1px;height:1px;opacity:0";
  parent.appendChild(area);
  try {
    area.focus();
    area.select();
    area.setSelectionRange(0, text.length);
    return (
      typeof document.execCommand === "function" && document.execCommand("copy")
    );
  } catch {
    return false;
  } finally {
    parent.removeChild(area);
    previous?.focus();
  }
}
