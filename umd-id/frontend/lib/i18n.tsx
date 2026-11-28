"use client";

import React, { createContext, useContext, useState, useEffect } from "react";
import uzMessages from "../messages/uz.json";
import enMessages from "../messages/en.json";
import ruMessages from "../messages/ru.json";

export type Locale = "uz" | "en" | "ru";

const translations: Record<Locale, any> = {
  uz: uzMessages,
  en: enMessages,
  ru: ruMessages,
};

interface I18nContextType {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: (keyPath: string) => string;
}

const I18nContext = createContext<I18nContextType>({
  locale: "uz",
  setLocale: () => {},
  t: (key) => key,
});

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>("uz");

  useEffect(() => {
    const saved = localStorage.getItem("umd_lang") as Locale;
    if (saved && (saved === "uz" || saved === "en" || saved === "ru")) {
      setLocaleState(saved);
    }
  }, []);

  const setLocale = (l: Locale) => {
    setLocaleState(l);
    localStorage.setItem("umd_lang", l);
  };

  const t = (keyPath: string): string => {
    const dict = translations[locale] || translations.uz;
    const parts = keyPath.split(".");
    let current: any = dict;

    for (const part of parts) {
      if (current && typeof current === "object" && part in current) {
        current = current[part];
      } else {
        // Fallback to english or key
        const enDict = translations.en;
        let enCurrent: any = enDict;
        for (const p of parts) {
          if (enCurrent && typeof enCurrent === "object" && p in enCurrent) {
            enCurrent = enCurrent[p];
          } else {
            return keyPath;
          }
        }
        return typeof enCurrent === "string" ? enCurrent : keyPath;
      }
    }

    return typeof current === "string" ? current : keyPath;
  };

  return (
    <I18nContext.Provider value={{ locale, setLocale, t }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useTranslation() {
  return useContext(I18nContext);
}
