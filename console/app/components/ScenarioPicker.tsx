import type { Scenario } from "@/lib/types";

export interface ScenarioPickerProps {
  scenarios: Scenario[];
  selected: string | null;
  onSelect: (id: string) => void;
  onRun: () => void;
  running: boolean;
}

/**
 * Scenario picker plus run button. Native radio inputs give the keyboard model
 * for free: tab into the group, arrow through S1–S7, tab to the run button,
 * enter — a keyboard-only run of the whole suite with no extra wiring.
 */
export function ScenarioPicker({ scenarios, selected, onSelect, onRun, running }: ScenarioPickerProps) {
  return (
    <form
      className="scenario-picker"
      onSubmit={(event) => {
        event.preventDefault();
        onRun();
      }}
    >
      <fieldset className="scenario-picker__group" role="radiogroup" aria-label="Scenario">
        <legend className="panel-label">SCENARIO</legend>
        {scenarios.map((s) => (
          <label className="scenario" key={s.id}>
            <input
              type="radio"
              name="scenario"
              value={s.id}
              checked={selected === s.id}
              onChange={() => onSelect(s.id)}
            />
            <span className="scenario__id">{s.id}</span>
            <span className="scenario__title">{s.title}</span>
          </label>
        ))}
      </fieldset>
      <button
        type="submit"
        className="button button--primary"
        disabled={running || selected === null}
        data-testid="run-button"
      >
        {running ? "Building rig…" : "▶ RUN SCENARIO"}
      </button>
    </form>
  );
}
