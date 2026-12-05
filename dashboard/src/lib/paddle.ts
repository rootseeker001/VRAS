/** Paddle.js (the hosted checkout overlay). Loaded only when someone clicks Upgrade, so other pages never touch it. */

interface PaddleJs {
  Environment: { set: (env: "sandbox") => void };
  Initialize: (o: {
    token: string;
    eventCallback?: (e: { name?: string }) => void;
  }) => void;
  Checkout: {
    open: (o: {
      transactionId: string;
      settings?: Record<string, unknown>;
    }) => void;
  };
}
declare global {
  interface Window {
    Paddle?: PaddleJs;
  }
}

const SRC = "https://cdn.paddle.com/paddle/v2/paddle.js";
let loading: Promise<PaddleJs> | null = null;
let initializedWith = "";
let onCompleted: (() => void) | null = null;

function load(): Promise<PaddleJs> {
  if (window.Paddle) return Promise.resolve(window.Paddle);
  loading ??= new Promise<PaddleJs>((resolve, reject) => {
    const s = document.createElement("script");
    s.src = SRC;
    s.async = true;
    s.onload = () =>
      window.Paddle
        ? resolve(window.Paddle)
        : reject(new Error("Paddle did not start"));
    s.onerror = () => {
      loading = null;
      reject(
        new Error(
          "Could not load the payment window. Check your connection or ad blocker and try again.",
        ),
      );
    };
    document.head.appendChild(s);
  });
  return loading;
}

/** Open the checkout for a transaction the server created for this organization. */
export async function openCheckout(
  opts: {
    transactionId: string;
    token: string;
    environment: "sandbox" | "live";
  },
  completed: () => void,
): Promise<void> {
  const paddle = await load();
  onCompleted = completed;
  const key = `${opts.environment}:${opts.token}`;
  if (initializedWith !== key) {
    if (opts.environment === "sandbox") paddle.Environment.set("sandbox");
    paddle.Initialize({
      token: opts.token,
      eventCallback: (e) => {
        if (e.name === "checkout.completed") onCompleted?.();
      },
    });
    initializedWith = key;
  }
  paddle.Checkout.open({
    transactionId: opts.transactionId,
    settings: { displayMode: "overlay", theme: "light" },
  });
}
