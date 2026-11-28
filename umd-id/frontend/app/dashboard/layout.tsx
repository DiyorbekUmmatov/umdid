"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  LayoutDashboard,
  User,
  Shield,
  Laptop,
  History,
  FileCheck,
  Fingerprint,
  ScanFace,
  LogOut,
  ChevronRight,
  ShieldCheck,
  Building2,
  Code2,
} from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api } from "@/lib/api";

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { t } = useTranslation();
  const pathname = usePathname();
  const router = useRouter();
  const [user, setUser] = useState<any>(null);

  useEffect(() => {
    api.users.getMe().then(setUser).catch(() => {
      // not authenticated -> redirect to login
      router.push("/login");
    });
  }, [pathname, router]);

  const navItems = [
    { label: t("dashboard.overview"), href: "/dashboard", icon: LayoutDashboard },
    { label: t("dashboard.profile"), href: "/dashboard/profile", icon: User },
    { label: t("dashboard.security"), href: "/dashboard/security", icon: Shield },
    { label: t("dashboard.devices"), href: "/dashboard/devices", icon: Laptop },
    { label: t("dashboard.activity"), href: "/dashboard/activity", icon: History },
    { label: t("dashboard.privacy"), href: "/dashboard/privacy", icon: FileCheck },
    { label: t("dashboard.organizations"), href: "/dashboard/organizations", icon: Building2 },
    { label: t("dashboard.developer"), href: "/dashboard/developer", icon: Code2 },
  ];

  return (
    <div className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8 flex flex-col md:flex-row gap-8">
      {/* Sidebar */}
      <aside className="w-full md:w-64 shrink-0 space-y-6">
        {/* User Card */}
        <div className="glass-panel p-5 rounded-2xl flex items-center gap-3 border border-slate-700/80">
          <div className="w-11 h-11 rounded-2xl bg-gradient-to-tr from-blue-600 to-indigo-600 flex items-center justify-center font-bold text-white text-base shadow-md shadow-blue-600/30">
            {user?.firstName ? user.firstName[0].toUpperCase() : "U"}
          </div>
          <div className="overflow-hidden">
            <h4 className="text-sm font-bold text-white truncate">
              {user?.firstName} {user?.lastName}
            </h4>
            <p className="text-xs text-slate-400 font-mono truncate">{user?.email}</p>
          </div>
        </div>

        {/* Navigation Tabs */}
        <nav className="glass-panel p-2 rounded-2xl space-y-1 border border-slate-700/80">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`flex items-center justify-between px-3.5 py-2.5 rounded-xl text-xs font-semibold transition-all ${
                  active
                    ? "bg-blue-600 text-white shadow-md shadow-blue-600/30"
                    : "text-slate-300 hover:text-white hover:bg-slate-800/60"
                }`}
              >
                <div className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4" />
                  <span>{item.label}</span>
                </div>
                {active && <ChevronRight className="w-3.5 h-3.5" />}
              </Link>
            );
          })}
        </nav>

        {/* Biometric Quick Setup Buttons */}
        <div className="glass-panel p-4 rounded-2xl space-y-2 border border-slate-700/80">
          <h5 className="text-[11px] uppercase font-bold text-slate-400 tracking-wider">
            Biometric Enclave
          </h5>
          <Link
            href="/setup/passkey"
            className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-xs font-medium text-blue-300 hover:bg-blue-500/10 transition-colors"
          >
            <Fingerprint className="w-4 h-4 text-blue-400" />
            <span>Manage Passkeys</span>
          </Link>
          <Link
            href="/setup/face"
            className="flex items-center gap-2.5 px-3 py-2 rounded-xl text-xs font-medium text-purple-300 hover:bg-purple-500/10 transition-colors"
          >
            <ScanFace className="w-4 h-4 text-purple-400" />
            <span>Camera Face Setup</span>
          </Link>
        </div>
      </aside>

      {/* Main Content Pane */}
      <section className="flex-1 min-w-0">{children}</section>
    </div>
  );
}
