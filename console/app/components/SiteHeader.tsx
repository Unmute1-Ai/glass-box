"use client";

import Link from "next/link";

export interface SiteHeaderProps {
  plan: string;
}

/** Console chrome: nav plus the current plan badge with its upgrade link. */
export function SiteHeader({ plan }: SiteHeaderProps) {
  return (
    <header className="site-header">
      <nav aria-label="Console sections" className="site-nav">
        <Link href="/" className="site-nav__brand">
          U1 HARNESS CONSOLE
        </Link>
        <Link href="/">RUN</Link>
        <Link href="/ledger">LEDGER</Link>
        <Link href="/plans">PLANS</Link>
      </nav>
      <p className="site-header__plan">
        plan: <strong>{plan}</strong> ·{" "}
        <Link href="/plans" className="site-header__upgrade">
          [upgrade]
        </Link>
      </p>
    </header>
  );
}
