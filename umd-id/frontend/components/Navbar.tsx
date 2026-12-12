"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { LogOut } from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { LanguageSwitcher } from "./LanguageSwitcher";
import { Logo } from "./Logo";
import { api } from "@/lib/api";

const AUTH_ROUTES = ["/login", "/register", "/verify", "/recover"];

export function Navbar() {
  const { t } = useTranslation();
  const pathname = usePathname();
  const [user, setUser] = useState<any>(null);

  useEffect(() => {
    api.users.getMe().then(setUser).catch(() => setUser(null));
  }, [pathname]);

  const handleLogout = async () => {
    try {
      await api.auth.logout();
    } finally {
      setUser(null);
      window.location.href = "/login";
    }
  };

  const isAuthPage = AUTH_ROUTES.includes(pathname);
  const isMarketing = pathname === "/";

  const links = [
    { href: "/#features", label: t("nav.features") },
    { href: "/#security", label: t("nav.security") },
    { href: "/#developers", label: t("nav.developers") },
    { href: "/#pricing", label: t("nav.pricing") },
  ];

  const initial = (user?.firstName?.[0] || user?.email?.[0] || "U").toUpperCase();

  return (
    <header className="sticky top-0 z-50 w-full border-b border-line bg-background/90 backdrop-blur supports-[backdrop-filter]:bg-background/75">
      <div className="page-container flex h-14 items-center justify-between gap-6">
        <div className="flex items-center gap-8">
          <Link href="/" aria-label="UMD ID" className="rounded-md">
            <Logo />
          </Link>

          {isMarketing && (
            <nav className="hidden items-center gap-1 md:flex">
              {links.map((l) => (
                <Link
                  key={l.href}
                  href={l.href}
                  className="rounded-md px-3 py-1.5 text-sm text-fg-muted transition-colors hover:text-fg"
                >
                  {l.label}
                </Link>
              ))}
            </nav>
          )}
        </div>

        <div className="flex items-center gap-2">
          <LanguageSwitcher />

          {!isAuthPage &&
            (user ? (
              <div className="flex items-center gap-1.5">
                <Link
                  href="/dashboard"
                  className="flex h-8 items-center gap-2 rounded-lg border border-line bg-surface pl-1 pr-3 text-sm text-fg transition-colors hover:bg-surface-raised"
                >
                  <span className="flex h-6 w-6 items-center justify-center rounded-md bg-neutral-800 text-[11px] font-bold text-fg">
                    {initial}
                  </span>
                  <span className="hidden max-w-[160px] truncate font-medium sm:inline">
                    {user.firstName || user.email}
                  </span>
                </Link>
                <button
                  type="button"
                  onClick={handleLogout}
                  title={t("nav.logout")}
                  aria-label={t("nav.logout")}
                  className="flex h-8 w-8 items-center justify-center rounded-lg text-fg-subtle transition-colors hover:bg-surface-raised hover:text-fg"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              </div>
            ) : (
              <div className="flex items-center gap-1.5">
                <Link href="/login" className="btn btn-ghost btn-sm">
                  {t("nav.login")}
                </Link>
                <Link href="/register" className="btn btn-primary btn-sm">
                  {t("nav.register")}
                </Link>
              </div>
            ))}
        </div>
      </div>
    </header>
  );
}
