"use client";

import React from "react";
import { useTranslation, Locale } from "@/lib/i18n";
import { Globe } from "lucide-react";

export function LanguageSwitcher() {
  const { locale, setLocale } = useTranslation();

  const languages: { code: Locale; label: string; flag: string }[] = [
    { code: "uz", label: "O'zbek", flag: "🇺🇿" },
    { code: "en", label: "English", flag: "🇺🇸" },
    { code: "ru", label: "Русский", flag: "🇷🇺" },
  ];

  return (
    <div className="flex items-center gap-1 bg-navy-800/80 backdrop-blur-md border border-slate-700/60 rounded-full px-2 py-1 text-xs text-slate-300">
      <Globe className="w-3.5 h-3.5 text-blue-400 mr-1" />
      {languages.map((l) => (
        <button
          key={l.code}
          onClick={() => setLocale(l.code)}
          className={`px-2 py-0.5 rounded-full transition-all duration-200 font-medium ${
            locale === l.code
              ? "bg-blue-600 text-white shadow-sm shadow-blue-500/50"
              : "hover:text-white hover:bg-slate-700/50"
          }`}
          title={l.label}
        >
          <span className="mr-1">{l.flag}</span>
          <span>{l.code.toUpperCase()}</span>
        </button>
      ))}
    </div>
  );
}
