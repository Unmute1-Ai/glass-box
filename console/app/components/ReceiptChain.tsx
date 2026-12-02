import type { Receipt } from "@/lib/types";
import { payloadToDisplay } from "@/lib/normalize";

/**
 * One row per receipt: seq, kind, expandable payload (native details for free
 * keyboard operability), and the prev_hash → digest link.
 */
export function ReceiptChain({ receipts }: { receipts: Receipt[] }) {
  return (
    <ol className="receipt-chain" data-testid="receipt-chain" aria-label="Receipt chain">
      {receipts.map((r) => (
        <li className="receipt" key={r.seq} data-seq={r.seq}>
          <span className="receipt__seq">{r.seq}</span>
          <span className="receipt__kind">{r.kind}</span>
          <details className="receipt__payload">
            <summary>payload</summary>
            <pre>{payloadToDisplay(r.payload)}</pre>
          </details>
          <code className="receipt__hashes">
            {short(r.prev_hash)} → {short(r.digest)}
          </code>
        </li>
      ))}
    </ol>
  );
}

function short(hash: string): string {
  return hash.slice(0, 12) + (hash.length > 12 ? "…" : "");
}
