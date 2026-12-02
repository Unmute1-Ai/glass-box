import type { Metadata } from "next";
import { SiteHeader } from "@/components/SiteHeader";
import "./globals.css";

export const metadata: Metadata = {
  title: "U1 Harness Console",
  description:
    "Run the verified U1 Control-Plane Harness scenarios S1–S7, inspect the receipt ledger, and manage plans.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <SiteHeader plan="observer" />
        <main className="site-main">{children}</main>
        <footer className="site-footer">
          <p>
            Runs execute against the checksummed vendored harness; the console renders the
            wrapper&apos;s response and never interprets it. Consent binding is logical, not
            cryptographic — these are demonstrations of the doctrine, not production consent records.
          </p>
        </footer>
      </body>
    </html>
  );
}
