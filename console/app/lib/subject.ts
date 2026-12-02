/**
 * The visitor's billing subject. The wrapper's middleware assigns and sets the
 * u1_subject cookie on first response; read it client-side and mint one only
 * if the cookie has not landed yet (first render before any API response).
 */

const COOKIE = "u1_subject";

export function readSubject(): string {
  if (typeof document === "undefined") return "";
  const match = document.cookie.match(new RegExp(`(?:^|;\\s*)${COOKIE}=([^;]+)`));
  return match ? decodeURIComponent(match[1]) : "";
}

/** Returns the current subject, assigning and persisting one if absent. */
export function ensureSubject(): string {
  const existing = readSubject();
  if (existing) return existing;
  const minted = `subject_${crypto.randomUUID()}`;
  if (typeof document !== "undefined") {
    document.cookie = `${COOKIE}=${encodeURIComponent(minted)}; path=/; max-age=2592000; samesite=lax`;
  }
  return minted;
}
