import type { Locale } from "./i18n";

const LOCALES: Record<Locale, string> = { en: "en-GB", ru: "ru-RU", uz: "uz-UZ" };

export function formatDateTime(value: string | number | Date | null | undefined, locale: Locale): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleString(LOCALES[locale], {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatDate(value: string | number | Date | null | undefined, locale: Locale): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleDateString(LOCALES[locale], { day: "numeric", month: "long", year: "numeric" });
}

/**
 * Human label for a server enum such as PASSKEY or LOGIN_FAILED. Looks up
 * `${prefix}.${value}` and falls back to "Login failed" style text.
 */
export function label(t: (key: string) => string, prefix: string, value: string | null | undefined): string {
  if (!value) return "";
  const key = `${prefix}.${value}`;
  const found = t(key);
  if (found !== key) return found;
  const words = value.toLowerCase().replace(/_/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}
