import type { Metadata, Viewport } from "next";
import { Bricolage_Grotesque, Plus_Jakarta_Sans } from "next/font/google";
import "./globals.css";
import { I18nProvider } from "@/lib/i18n";
import { Navbar } from "@/components/Navbar";
import { Footer } from "@/components/Footer";

// Same type pairing as the house style: Bricolage Grotesque (display, opsz 12–96)
// and Plus Jakarta Sans (UI text). Self-hosted by next/font at build time.
const display = Bricolage_Grotesque({
  subsets: ["latin", "latin-ext"],
  axes: ["opsz"],
  variable: "--font-display",
  display: "swap",
});

const ui = Plus_Jakarta_Sans({
  subsets: ["latin", "latin-ext", "cyrillic-ext"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-ui",
  display: "swap",
});

export const metadata: Metadata = {
  title: {
    default: "UMD ID — Passkey and face authentication",
    template: "%s · UMD ID",
  },
  description:
    "Passwordless sign-in for your product: FIDO2 passkeys and face verification with liveness checks, delivered as a hosted portal and a REST API.",
};

export const viewport: Viewport = {
  themeColor: "#0b0b0d",
  colorScheme: "dark",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="uz" className={`dark ${display.variable} ${ui.variable}`}>
      <body className="flex min-h-screen flex-col">
        <I18nProvider>
          <Navbar />
          <main className="flex flex-1 flex-col">{children}</main>
          <Footer />
        </I18nProvider>
      </body>
    </html>
  );
}
