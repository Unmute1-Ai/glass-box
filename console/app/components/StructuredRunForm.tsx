"use client";

import { useState } from "react";
import type { RunRequest } from "@/lib/types";

export interface StructuredRunFormProps {
  onRun: (request: RunRequest) => void;
  running: boolean;
}

interface StructuredFields {
  interpretation: string;
  confidence: string;
  actionType: string;
  scope: string;
  key: string;
  value: string;
  postconditions: string;
  consentGranted: boolean;
  consentVia: string;
  urgency: string;
}

const INITIAL: StructuredFields = {
  interpretation: "turn on the pump",
  confidence: "0.88",
  actionType: "modify_device_setting",
  scope: "urn:u1:devices:home",
  key: "pump_mode",
  value: "on",
  postconditions: "pump_mode=on",
  consentGranted: true,
  consentVia: "asl_gloss",
  urgency: "2",
};

/**
 * Enterprise structured-run entry: state/action/postconditions/consent, the
 * same fields the wrapper's RunRequest accepts. Validation is inline and
 * field-level; the request is only built once the fields parse.
 */
export function StructuredRunForm({ onRun, running }: StructuredRunFormProps) {
  const [fields, setFields] = useState<StructuredFields>(INITIAL);

  const confidence = Number(fields.confidence);
  const urgency = Number(fields.urgency);
  const fieldErrors = validate(fields, confidence, urgency);
  const hasErrors = Object.keys(fieldErrors).length > 0;

  function buildRequest(): RunRequest | null {
    if (hasErrors) return null;
    const postconditions = fields.postconditions
      .split(",")
      .map((pair) => pair.trim())
      .filter((pair) => pair.length > 0)
      .map((pair) => {
        const [k, v] = pair.split("=");
        return [k, v ?? ""] as [string, string];
      });
    return {
      state: {
        interpretation: fields.interpretation,
        confidence,
        accessibilities: ["ASL"],
        urgency,
      },
      action: {
        action_type: fields.actionType,
        scope: fields.scope,
        key: fields.key,
        value: fields.value,
        urgency,
      },
      postconditions,
      consent: {
        granted: fields.consentGranted,
        via: fields.consentVia || null,
      },
    };
  }

  return (
    <form
      className="structured-run"
      aria-label="Structured custom run (Enterprise)"
      onSubmit={(event) => {
        event.preventDefault();
        const request = buildRequest();
        if (request !== null) onRun(request);
      }}
    >
      <h3 className="panel-label">ENTERPRISE: STRUCTURED CUSTOM RUN</h3>
      <div className="structured-run__grid">
        <Field label="interpretation" error={fieldErrors.interpretation}>
          <input value={fields.interpretation} onChange={(e) => setFields({ ...fields, interpretation: e.target.value })} />
        </Field>
        <Field label="confidence (0–1)" error={fieldErrors.confidence}>
          <input value={fields.confidence} onChange={(e) => setFields({ ...fields, confidence: e.target.value })} />
        </Field>
        <Field label="action_type" error={fieldErrors.actionType}>
          <input value={fields.actionType} onChange={(e) => setFields({ ...fields, actionType: e.target.value })} />
        </Field>
        <Field label="scope" error={fieldErrors.scope}>
          <input value={fields.scope} onChange={(e) => setFields({ ...fields, scope: e.target.value })} />
        </Field>
        <Field label="key" error={fieldErrors.key}>
          <input value={fields.key} onChange={(e) => setFields({ ...fields, key: e.target.value })} />
        </Field>
        <Field label="value" error={fieldErrors.value}>
          <input value={fields.value} onChange={(e) => setFields({ ...fields, value: e.target.value })} />
        </Field>
        <Field label="postconditions (k=v, k=v)" error={fieldErrors.postconditions}>
          <input value={fields.postconditions} onChange={(e) => setFields({ ...fields, postconditions: e.target.value })} />
        </Field>
        <Field label="urgency (1–3)" error={fieldErrors.urgency}>
          <input value={fields.urgency} onChange={(e) => setFields({ ...fields, urgency: e.target.value })} />
        </Field>
      </div>
      <div className="structured-run__consent">
        <label>
          <input
            type="checkbox"
            checked={fields.consentGranted}
            onChange={(e) => setFields({ ...fields, consentGranted: e.target.checked })}
          />
          consent granted
        </label>
        <label>
          via{" "}
          <select value={fields.consentVia} onChange={(e) => setFields({ ...fields, consentVia: e.target.value })}>
            <option value="asl_gloss">asl_gloss</option>
            <option value="plain_text">plain_text</option>
            <option value="">(none)</option>
          </select>
        </label>
      </div>
      <button type="submit" className="button" disabled={running || hasErrors}>
        {running ? "Building rig…" : "▶ RUN STRUCTURED"}
      </button>
      <p className="structured-run__note">Enterprise plan required — structured runs are gated like every run.</p>
    </form>
  );
}

function Field({
  label,
  error,
  children,
}: {
  label: string;
  error?: string;
  children: React.ReactNode;
}) {
  return (
    <label className="field">
      <span className="field__label">{label}</span>
      {children}
      {error ? <span className="field__error">{error}</span> : null}
    </label>
  );
}

function validate(fields: StructuredFields, confidence: number, urgency: number): Record<string, string> {
  const errors: Record<string, string> = {};
  if (fields.interpretation.trim() === "") errors.interpretation = "required";
  if (fields.confidence.trim() === "" || Number.isNaN(confidence) || confidence < 0 || confidence > 1) {
    errors.confidence = "must be a number between 0 and 1";
  }
  for (const name of ["actionType", "scope", "key", "value"] as const) {
    if (fields[name].trim() === "") errors[name] = "required";
  }
  for (const pair of fields.postconditions.split(",")) {
    if (pair.trim() !== "" && !pair.includes("=")) {
      errors.postconditions = "use key=value pairs separated by commas";
      break;
    }
  }
  if (Number.isNaN(urgency) || urgency < 1 || urgency > 3) {
    errors.urgency = "must be 1, 2 or 3";
  }
  return errors;
}
