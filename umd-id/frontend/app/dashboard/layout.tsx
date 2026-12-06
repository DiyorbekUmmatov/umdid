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
  Building2,
  Code2,
  type LucideIcon,
} from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

type NavItem = { label: string; href: string; icon: LucideIcon };

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { t } = useTranslation();
  const pathname = usePathname();
  const router = useRouter();
  const [user, setUser] = useState<any>(null);

  useEffect(() => {
    api.users
      .getMe()
      .then(setUser)
      .catch(() => router.push("/login"));
  }, [pathname, router]);

  const groups: { title: string; items: NavItem[] }[] = [
    {
      title: t("dashboard.account"),
      items: [
        { label: t("dashboard.overview"), href: "/dashboard", icon: LayoutDashboard },
        { label: t("dashboard.profile"), href: "/dashboard/profile", icon: User },
        { label: t("dashboard.security"), href: "/dashboard/security", icon: Shield },
        { label: t("dashboard.devices"), href: "/dashboard/devices", icon: Laptop },
        { label: t("dashboard.activity"), href: "/dashboard/activity", icon: History },
        { label: t("dashboard.privacy"), href: "/dashboard/privacy", icon: FileCheck },
      ],
    },
    {
      title: t("dashboard.methods"),
      items: [
        { label: t("dashboard.passkeys"), href: "/setup/passkey", icon: Fingerprint },
        { label: t("dashboard.faceVerification"), href: "/setup/face", icon: ScanFace },
      ],
    },
    {
      title: t("dashboard.workspace"),
      items: [
        { label: t("dashboard.organizations"), href: "/dashboard/organizations", icon: Building2 },
        { label: t("dashboard.developer"), href: "/dashboard/developer", icon: Code2 },
      ],
    },
  ];

  const initial = (user?.firstName?.[0] || user?.email?.[0] || "U").toUpperCase();

  return (
    <div className="page-container flex flex-1 flex-col gap-8 py-8 md:flex-row md:gap-10">
      <aside className="w-full shrink-0 md:w-56">
        <div className="mb-6 flex items-center gap-3 px-2">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-line-strong bg-surface-raised text-sm font-bold text-fg">
            {initial}
          </span>
          <div className="min-w-0">
            <p className="truncate text-sm font-semibold text-fg">
              {user ? `${user.firstName ?? ""} ${user.lastName ?? ""}`.trim() || user.email : " "}
            </p>
            <p className="truncate text-xs text-fg-subtle">{user?.email ?? " "}</p>
          </div>
        </div>

        <nav className="flex gap-6 overflow-x-auto pb-2 md:block md:space-y-6 md:overflow-visible md:pb-0">
          {groups.map((group) => (
            <div key={group.title} className="shrink-0">
              <p className="eyebrow mb-2 hidden px-2 md:block">{group.title}</p>
              <ul className="flex gap-1 md:block md:space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = pathname === item.href;
                  return (
                    <li key={item.href}>
                      <Link
                        href={item.href}
                        aria-current={active ? "page" : undefined}
                        className={cn(
                          "flex items-center gap-2.5 whitespace-nowrap rounded-lg px-2 py-1.5 text-sm transition-colors",
                          active
                            ? "bg-surface-raised font-medium text-fg"
                            : "text-fg-muted hover:bg-surface hover:text-fg"
                        )}
                      >
                        <Icon className={cn("h-4 w-4", active ? "text-brand-400" : "text-fg-subtle")} strokeWidth={1.75} />
                        {item.label}
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>
      </aside>

      <section className="min-w-0 flex-1">{children}</section>
    </div>
  );
}
