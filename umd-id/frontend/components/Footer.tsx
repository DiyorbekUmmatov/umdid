"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useTranslation } from "@/lib/i18n";
import { Logo } from "./Logo";

export function Footer() {
  const { t } = useTranslation();
  const pathname = usePathname();
  const year = new Date().getFullYear();

  // Product surfaces (auth, dashboard, setup) get a slim footer; the marketing page gets the full one.
  if (pathname !== "/") {
    return (
      <footer className="border-t border-line">
        <div className="page-container flex h-14 items-center justify-between text-xs text-fg-subtle">
          <span>© {year} UMD ID</span>
          <div className="flex items-center gap-4">
            <Link href="/dashboard/privacy" className="hover:text-fg">
              {t("footer.privacy")}
            </Link>
            <Link href="/dashboard/developer" className="hover:text-fg">
              {t("footer.docs")}
            </Link>
          </div>
        </div>
      </footer>
    );
  }

  const columns = [
    {
      title: t("footer.product"),
      links: [
        { href: "/#features", label: t("footer.features") },
        { href: "/#security", label: t("footer.security") },
        { href: "/#pricing", label: t("footer.pricing") },
        { href: "/login", label: t("footer.signIn") },
      ],
    },
    {
      title: t("footer.developers"),
      links: [
        { href: "/dashboard/developer", label: t("footer.docs") },
        { href: "/v3/api-docs", label: t("footer.openapi"), external: true },
        { href: "/dashboard/developer", label: t("footer.sdk") },
      ],
    },
    {
      title: t("footer.company"),
      links: [
        { href: "/dashboard/privacy", label: t("footer.privacy") },
        { href: "/register", label: t("footer.terms") },
      ],
    },
  ];

  return (
    <footer className="border-t border-line">
      <div className="page-container py-14">
        <div className="grid grid-cols-2 gap-10 md:grid-cols-[1.5fr_1fr_1fr_1fr]">
          <div className="col-span-2 max-w-xs space-y-3 md:col-span-1">
            <Logo />
            <p className="text-sm leading-relaxed text-fg-muted">{t("footer.tagline")}</p>
          </div>

          {columns.map((col) => (
            <div key={col.title}>
              <h4 className="eyebrow mb-4">{col.title}</h4>
              <ul className="space-y-2.5 text-sm">
                {col.links.map((l) => (
                  <li key={l.label}>
                    {l.external ? (
                      <a href={l.href} target="_blank" rel="noreferrer" className="text-fg-muted transition-colors hover:text-fg">
                        {l.label}
                      </a>
                    ) : (
                      <Link href={l.href} className="text-fg-muted transition-colors hover:text-fg">
                        {l.label}
                      </Link>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>

        <div className="mt-12 flex flex-col gap-2 border-t border-line pt-6 text-xs text-fg-subtle sm:flex-row sm:items-center sm:justify-between">
          <p>
            © {year} UMD ID. {t("footer.rights")}
          </p>
          <p>{t("footer.location")}</p>
        </div>
      </div>
    </footer>
  );
}
