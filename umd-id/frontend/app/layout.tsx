import type { Metadata } from "next";
import "./globals.css";
import { I18nProvider } from "@/lib/i18n";
import { Navbar } from "@/components/Navbar";
import { Footer } from "@/components/Footer";

export const metadata: Metadata = {
  title: "UMD ID — Biometric Authentication Platform",
  description: "Enterprise standalone passwordless authentication using FIDO2 WebAuthn Passkeys and independent camera face recognition.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="uz" className="dark">
      <body className="bg-navy-900 text-slate-100 flex flex-col min-height-screen antialiased selection:bg-blue-600 selection:text-white">
        <I18nProvider>
          <Navbar />
          <main className="flex-1 flex flex-col">{children}</main>
          <Footer />
        </I18nProvider>
      </body>
    </html>
  );
}
