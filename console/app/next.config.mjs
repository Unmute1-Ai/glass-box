/** @type {import('next').NextConfig} */

// Security headers: the baseline carried over from the retired commercial-site
// (vercel.json), tightened rather than loosened: connect-src now names the
// origins the console actually talks to (same-origin API + Stripe test mode).
// Two deliberate deviations from the brochure baseline, both required for a
// hydrating React app to run at all:
//   - script-src 'self' 'unsafe-inline'  (Next.js inline bootstrap/hydration data)
//   - style-src 'unsafe-inline'          (Next.js injects inline styles)
// Everything else stays as strict as the brochure's policy.
const STRIPE_ORIGINS = "https://api.stripe.com https://checkout.stripe.com";

const CSP = [
  "default-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "object-src 'none'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  `connect-src 'self' ${STRIPE_ORIGINS}`,
].join("; ");

const SECURITY_HEADERS = [
  { key: "Content-Security-Policy", value: CSP },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "no-referrer" },
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), payment=()",
  },
];

const WRAPPER_URL = process.env.WRAPPER_URL ?? "http://127.0.0.1:8000";

const nextConfig = {
  async headers() {
    return [{ source: "/(.*)", headers: SECURITY_HEADERS }];
  },
  async rewrites() {
    // Same-origin proxy to the FastAPI wrapper: the browser only ever talks to
    // this origin, so connect-src 'self' holds.
    return [
      {
        source: "/api/:path*",
        destination: `${WRAPPER_URL}/api/:path*`,
      },
    ];
  },
};

export default nextConfig;
