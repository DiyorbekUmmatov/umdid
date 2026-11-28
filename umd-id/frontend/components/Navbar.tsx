"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ShieldCheck, Fingerprint, ScanFace, User, LogOut } from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { LanguageSwitcher } from "./LanguageSwitcher";
import { api } from "@/lib/api";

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
      setUser(null);
      window.location.href = "/login";
    } catch {
      window.location.href = "/login";
    }
  };

  const isAuthPage = pathname === "/login" || pathname === "/register" || pathname === "/verify";

  return (
    <header className="sticky top-0 z-50 w-full backdrop-blur-xl bg-navy-900/80 border-b border-slate-800/80">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
        {/* Brand */}
        <Link href="/" className="flex items-center gap-3 group">
          <div className="relative w-9 h-9 rounded-xl bg-gradient-to-tr from-blue-600 via-indigo-600 to-purple-600 flex items-center justify-center shadow-lg shadow-blue-500/20 group-hover:shadow-blue-500/40 transition-all duration-300">
            <ShieldCheck className="w-5 h-5 text-white" />
            <div className="absolute -inset-0.5 rounded-xl bg-blue-500 opacity-20 blur group-hover:opacity-40 transition-opacity" />
          </div>
          <div className="flex flex-col">
            <span className="font-extrabold text-lg tracking-tight bg-gradient-to-r from-white via-slate-100 to-slate-300 bg-clip-text text-transparent">
              UMD ID
            </span>
            <span className="text-[10px] uppercase tracking-widest text-blue-400 font-semibold -mt-1">
              Biometric Auth
            </span>
          </div>
        </Link>

        {/* Navigation links */}
        {!isAuthPage && (
          <nav className="hidden md:flex items-center gap-6 text-sm text-slate-300">
            <Link href="/#features" className="hover:text-blue-400 transition-colors">
              {t("nav.features")}
            </Link>
            <Link href="/#security" className="hover:text-blue-400 transition-colors">
              {t("nav.security")}
            </Link>
            <Link href="/#architecture" className="hover:text-blue-400 transition-colors">
              {t("nav.architecture")}
            </Link>
            <Link href="/dashboard" className="hover:text-blue-400 transition-colors">
              {t("nav.dashboard")}
            </Link>
          </nav>
        )}

        {/* Controls & Actions */}
        <div className="flex items-center gap-3">
          <LanguageSwitcher />

          {user ? (
            <div className="flex items-center gap-2">
              <Link
                href="/dashboard"
                className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-800/70 hover:bg-slate-700/80 border border-slate-700 text-sm text-slate-200 transition-all"
              >
                <div className="w-6 h-6 rounded-full bg-blue-600 flex items-center justify-center text-xs font-bold text-white">
                  {user.firstName ? user.firstName[0].toUpperCase() : "U"}
                </div>
                <span className="hidden sm:inline font-medium">{user.firstName || user.email}</span>
              </Link>
              <button
                onClick={handleLogout}
                className="p-2 rounded-lg bg-slate-800/50 hover:bg-red-500/20 text-slate-400 hover:text-red-400 border border-slate-700/60 transition-colors"
                title={t("nav.logout")}
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          ) : (
            <div className="flex items-center gap-2">
              <Link
                href="/login"
                className="px-3.5 py-1.5 text-sm font-medium text-slate-300 hover:text-white transition-colors"
              >
                {t("nav.login")}
              </Link>
              <Link
                href="/register"
                className="px-4 py-1.5 rounded-lg text-sm font-semibold bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white shadow-md shadow-blue-600/30 hover:shadow-blue-600/50 transition-all duration-200"
              >
                {t("nav.register")}
              </Link>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
