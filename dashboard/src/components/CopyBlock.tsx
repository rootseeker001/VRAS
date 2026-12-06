import { useRef, useState } from "react";
import { copyText } from "../lib/clipboard";

export function CopyBlock({ label, text }: { label: string; text: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const box = useRef<HTMLDivElement>(null);
  const pre = useRef<HTMLPreElement>(null);

  async function copy() {
    const ok = await copyText(text, box.current);
    if (!ok && pre.current) {
      // Last resort: select the text so Ctrl+C / long-press works.
      const range = document.createRange();
      range.selectNodeContents(pre.current);
      const sel = window.getSelection();
      sel?.removeAllRanges();
      sel?.addRange(range);
    }
    setState(ok ? "copied" : "failed");
    setTimeout(() => setState("idle"), ok ? 1500 : 6000);
  }

  return (
    <div ref={box}>
      <div className="mb-1 flex items-center justify-between">
        <span className="text-sm font-medium text-slate-700">{label}</span>
        <button
          type="button"
          className="text-xs font-medium text-sky-700 hover:underline"
          onClick={() => void copy()}
        >
          {state === "copied" ? "Copied ✓" : "Copy"}
        </button>
      </div>
      <pre
        ref={pre}
        className="select-all overflow-x-auto whitespace-pre-wrap break-all rounded-md bg-slate-900 p-3 text-xs leading-relaxed text-slate-100"
      >
        {text}
      </pre>
      {state === "failed" && (
        <p role="status" className="mt-1 text-xs text-amber-800">
          Your browser blocked copying. The text is selected: press Ctrl+C
          (Cmd+C on Mac).
        </p>
      )}
    </div>
  );
}
