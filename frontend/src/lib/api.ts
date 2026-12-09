export type Me = {
  id: string;
  username: string;
  email: string;
  role: string;
  is_active: boolean;
  created_at: string;
  permissions: string[];
};

// Tokens live in httpOnly cookies that scripts cannot read. This marker is only a UI hint, never a credential.
const MARKER = "tl_signed_in";
const CSRF_HEADER = "X-ThreatLens";

function mark(signedIn: boolean): void {
  try {
    if (signedIn) localStorage.setItem(MARKER, "1");
    else localStorage.removeItem(MARKER);
    sessionStorage.removeItem("tl_access");
    sessionStorage.removeItem("tl_refresh");
  } catch {
    /* storage unavailable */
  }
}

export function isLoggedIn(): boolean {
  try {
    return localStorage.getItem(MARKER) === "1";
  } catch {
    return false;
  }
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function errorDetail(res: Response, fallback: string): Promise<string> {
  try {
    const body = await res.json();
    if (typeof body.detail === "string") return body.detail;
  } catch {
    /* non-JSON error body */
  }
  return fallback;
}

export async function login(username: string, password: string): Promise<void> {
  const res = await fetch("/api/v1/auth/login", {
    method: "POST",
    body: new URLSearchParams({ username, password }),
    headers: { [CSRF_HEADER]: "1" },
    credentials: "same-origin",
  });
  if (res.status === 429) throw new ApiError(429, "Too many failed sign-in attempts. Wait a few minutes and try again.");
  if (res.status === 401) throw new ApiError(401, "Incorrect username or password");
  if (!res.ok) throw new ApiError(res.status, await errorDetail(res, `Login failed (${res.status})`));
  mark(true);
}

export function logout(): void {
  mark(false);
  void fetch("/api/v1/auth/logout", {
    method: "POST",
    headers: { [CSRF_HEADER]: "1" },
    credentials: "same-origin",
    keepalive: true,
  }).catch(() => undefined);
}

let refreshing: Promise<boolean> | null = null;

async function refreshSession(): Promise<boolean> {
  if (!refreshing) {
    refreshing = (async () => {
      try {
        const res = await fetch("/api/v1/auth/refresh", {
          method: "POST",
          headers: { [CSRF_HEADER]: "1" },
          credentials: "same-origin",
        });
        return res.ok;
      } catch {
        return false;
      } finally {
        refreshing = null;
      }
    })();
  }
  return refreshing;
}

async function send(path: string, init: RequestInit = {}): Promise<Response> {
  const run = () => {
    const headers = new Headers(init.headers);
    headers.set(CSRF_HEADER, "1");
    if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
    return fetch(`/api/v1${path}`, { ...init, headers, credentials: "same-origin" });
  };
  let res = await run();
  if (res.status === 401 && (await refreshSession())) res = await run();
  if (res.status === 401) {
    mark(false);
    // eslint-disable-next-line @next/next/no-location-assign-relative-destination -- a full reload on purpose: it discards all in-memory state once the session has ended
    window.location.href = "/login";
    throw new ApiError(401, "Session expired");
  }
  return res;
}

export async function api<T = unknown>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await send(path, init);
  if (!res.ok) throw new ApiError(res.status, await errorDetail(res, `Request failed (${res.status})`));
  return (await res.json()) as T;
}

export async function wsTicket(): Promise<string> {
  return (await api<{ ticket: string }>("/auth/ws-ticket")).ticket;
}

export async function downloadFile(path: string, fallbackName: string): Promise<void> {
  const res = await send(path);
  if (!res.ok) throw new ApiError(res.status, await errorDetail(res, `Download failed (${res.status})`));
  const blob = await res.blob();
  const match = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "");
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = match?.[1] ?? fallbackName;
  a.click();
  URL.revokeObjectURL(url);
}
