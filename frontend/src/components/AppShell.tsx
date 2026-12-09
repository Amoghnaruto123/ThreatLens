"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useContext, useEffect, useState } from "react";
import { api, isLoggedIn, logout, type Me } from "@/lib/api";
import { pretty } from "@/lib/format";

const MeContext = createContext<Me | null>(null);

export function useMe(): Me {
  const me = useContext(MeContext);
  if (!me) throw new Error("useMe must be used inside AppShell");
  return me;
}

const NAV = [
  { href: "/analyst", label: "Alert queue", perm: "alerts.manage", ready: true },
  { href: "/incidents", label: "Incidents", perm: "incidents.manage", ready: true },
  { href: "/hunt", label: "Threat hunting", perm: "intel.search", ready: true },
  { href: "/events", label: "Event search", perm: "intel.search", ready: true },
  { href: "/executive", label: "Executive", perm: "dashboards.view", ready: true },
  { href: "/reports", label: "Reports", perm: "reports.generate", ready: true },
];

function Logo() {
  return (
    <svg viewBox="0 0 24 24" className="h-6 w-6 text-sky-400" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
      <path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3z" />
      <circle cx="12" cy="11" r="2.5" />
      <path d="M12 13.5V16" />
    </svg>
  );
}

export default function AppShell({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isLoggedIn()) {
      router.replace("/login");
      return;
    }
    api<Me>("/auth/me")
      .then(setMe)
      .catch((e: unknown) => setError(e instanceof Error ? e.message : "Could not load your profile"));
  }, [router]);

  if (!me) {
    return <div className="grid min-h-screen place-items-center text-sm text-slate-400">{error ?? "Loading..."}</div>;
  }

  const signOut = () => {
    logout();
    router.replace("/login");
  };

  const nav = NAV.filter((n) => me.permissions.includes(n.perm));

  return (
    <MeContext.Provider value={me}>
      <div className="flex min-h-screen">
        <aside className="hidden w-60 shrink-0 flex-col border-r border-slate-800 bg-slate-900/40 md:flex">
          <div className="flex items-center gap-2 px-5 py-5">
            <Logo />
            <span className="text-base font-semibold tracking-tight">ThreatLens</span>
          </div>
          <nav className="flex-1 space-y-1 px-3">
            {nav.map((n) =>
              n.ready ? (
                <Link
                  key={n.href}
                  href={n.href}
                  className={`block rounded-md px-3 py-2 text-sm ${
                    pathname.startsWith(n.href) ? "bg-sky-500/15 text-sky-200" : "text-slate-300 hover:bg-slate-800"
                  }`}
                >
                  {n.label}
                </Link>
              ) : (
                <span key={n.href} className="flex items-center justify-between rounded-md px-3 py-2 text-sm text-slate-500">
                  {n.label}
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase tracking-wide">soon</span>
                </span>
              ),
            )}
          </nav>
          <div className="border-t border-slate-800 px-5 py-4">
            <p className="text-sm font-medium">{me.username}</p>
            <p className="text-xs capitalize text-slate-400">{pretty(me.role)}</p>
            <button onClick={signOut} className="mt-3 text-xs text-slate-400 underline-offset-2 hover:text-slate-200 hover:underline">
              Sign out
            </button>
          </div>
        </aside>
        <div className="flex min-w-0 flex-1 flex-col">
          <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3 md:hidden">
            <span className="flex items-center gap-2 font-semibold">
              <Logo /> ThreatLens
            </span>
            <button onClick={signOut} className="text-xs text-slate-400">
              Sign out
            </button>
          </div>
          <main className="min-w-0 flex-1">{children}</main>
        </div>
      </div>
    </MeContext.Provider>
  );
}
