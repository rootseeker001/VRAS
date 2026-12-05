import { copyText } from "../lib/clipboard";

afterEach(() => {
  vi.restoreAllMocks();
  Object.defineProperty(navigator, "clipboard", {
    value: undefined,
    configurable: true,
  });
});

function setClipboard(writeText: (t: string) => Promise<void>) {
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });
}

describe("copyText", () => {
  it("uses the async clipboard API when it works", async () => {
    const write = vi.fn().mockResolvedValue(undefined);
    setClipboard(write);
    expect(await copyText("secret")).toBe(true);
    expect(write).toHaveBeenCalledWith("secret");
  });

  it("falls back to execCommand when the clipboard API is refused", async () => {
    setClipboard(() =>
      Promise.reject(new DOMException("denied", "NotAllowedError")),
    );
    const exec = vi.fn().mockReturnValue(true);
    document.execCommand = exec;
    expect(await copyText("secret")).toBe(true);
    expect(exec).toHaveBeenCalledWith("copy");
    expect(document.querySelector("textarea")).toBeNull(); // helper cleans up after itself
  });

  it("falls back when there is no clipboard API at all (plain http)", async () => {
    document.execCommand = vi.fn().mockReturnValue(true);
    expect(await copyText("secret")).toBe(true);
  });

  it("reports failure instead of pretending it copied", async () => {
    setClipboard(() => Promise.reject(new Error("no")));
    document.execCommand = vi.fn().mockReturnValue(false);
    expect(await copyText("secret")).toBe(false);
  });

  it("adds the temporary textarea inside the given host element", async () => {
    document.execCommand = vi.fn().mockImplementation(() => {
      expect(host.querySelector("textarea")).not.toBeNull();
      return true;
    });
    const host = document.createElement("div");
    document.body.appendChild(host);
    expect(await copyText("x", host)).toBe(true);
    host.remove();
  });
});
