"use client";

import React from "react";
import { useTranslation, Locale } from "@/lib/i18n";
import { cn } from "@/lib/utils";

const LANGUAGES: { code: Locale; label: string }[] = [
  { code: "uz", label: "O'zbekcha" },
  { code: "en", label: "English" },
  { code: "ru", label: "Русский" },
];

export function LanguageSwitcher({ className }: { className?: string }) {
  const { locale, setLocale } = useTranslation();

  return (
    <div
      role="group"
      aria-label="Language"
      className={cn(
        "inline-flex h-8 items-center rounded-lg border border-line bg-surface p-0.5 text-[11px] font-semibold",
        className
      )}
    >
      {LANGUAGES.map((l) => {
        const active = locale === l.code;
        return (
          <button
            key={l.code}
            type="button"
            onClick={() => setLocale(l.code)}
            aria-pressed={active}
            title={l.label}
            className={cn(
              "h-full rounded-md px-2 uppercase tracking-wide transition-colors",
              active ? "bg-surface-raised text-fg shadow-sm" : "text-fg-subtle hover:text-fg"
            )}
          >
            {l.code}
          </button>
        );
      })}
    </div>
  );
}
