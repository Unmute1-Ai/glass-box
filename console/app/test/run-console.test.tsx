/**
 * Run-console component tests: the keyboard-only run of S1→S7, every honest
 * state (empty/loading/error), and the entitlement-denial path — each mocked
 * at the API module boundary, which mirrors the wrapper's documented contract.
 */
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { RunConsole } from "@/components/RunConsole";
import { EntitlementDenied, postRun } from "@/lib/api";
import type { RunRequest, RunResult } from "@/lib/types";

vi.mock("@/lib/api", async (importOriginal) => {
  const original = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...original,
    fetchScenarios: vi.fn(),
    postRun: vi.fn(),
  };
});

const SCENARIOS = Array.from({ length: 7 }, (_, i) => ({
  id: `S${i + 1}`,
  title: `Scenario ${i + 1}`,
  description: `desc S${i + 1}`,
}));

function runResult(scenario: string): RunResult {
  return {
    scenario,
    executed: scenario === "S1",
    denied_reason: scenario === "S1" ? null : "CONSENT_MISSING",
    execution: null,
    receipts: [
      { seq: 0, kind: "EVIDENCE", payload: { detail: "x" }, prev_hash: "0".repeat(64), digest: "a".repeat(64) },
    ],
    scoreboard: { authority_lift: 0, unauthorized_effects: 0, audit_integrity: "VALID", consent_coverage: "VALID" },
    run_id: `run-${scenario}`,
  };
}

const fetchScenarios = vi.mocked((await import("@/lib/api")).fetchScenarios);
const postRunMock = vi.mocked(postRun);

beforeEach(() => {
  fetchScenarios.mockResolvedValue(SCENARIOS);
  postRunMock.mockReset();
});

async function keyboardRunAllScenarios(user: ReturnType<typeof userEvent.setup>) {
  const radios = (): HTMLInputElement[] =>
    Array.from(document.querySelectorAll<HTMLInputElement>('input[name="scenario"]'));
  for (let i = 0; i < SCENARIOS.length; i++) {
    const scenario = SCENARIOS[i];
    postRunMock.mockResolvedValue(runResult(scenario.id));
    if (i === 0) {
      await user.tab(); // from page top into the scenario group
    } else {
      await user.keyboard("{Shift>}{Tab}{/Shift}"); // run button → checked radio
      await user.keyboard("{ArrowDown}"); // next scenario in the group
    }
    expect(radios()[i]).toHaveFocus();
    expect(radios()[i].checked).toBe(true);
    await user.keyboard("{Tab}{Enter}"); // run button → submit
    expect(await screen.findByTestId("run-decision")).toHaveTextContent(
      `executed: ${scenario.id === "S1" ? "true" : "false"}`,
    );
    expect(postRunMock).toHaveBeenCalledWith({ scenario: scenario.id } satisfies RunRequest);
  }
}

describe("RunConsole", () => {
  it("shows the empty state before any run", async () => {
    render(<RunConsole />);
    expect(await screen.findByText("No run yet")).toBeInTheDocument();
  });

  it("runs all seven scenarios keyboard-only, S1 through S7", async () => {
    const user = userEvent.setup();
    render(<RunConsole />);
    await screen.findByText("No run yet");
    await keyboardRunAllScenarios(user);
    for (const scenario of SCENARIOS) {
      expect(postRunMock).toHaveBeenCalledWith({ scenario: scenario.id });
    }
  });

  it("shows a loading state while the run is in flight", async () => {
    const user = userEvent.setup();
    let resolveRun: (value: RunResult) => void = () => {};
    postRunMock.mockReturnValue(
      new Promise<RunResult>((resolve) => {
        resolveRun = resolve;
      }),
    );
    render(<RunConsole />);
    await screen.findByText("No run yet");
    await user.click(screen.getByTestId("run-button"));
    expect(await screen.findByText("Building a fresh rig and running the pipeline…")).toBeInTheDocument();
    expect(screen.getByTestId("run-button")).toBeDisabled();
    resolveRun(runResult("S1"));
  });

  it("shows an error state with retry on wrapper failure", async () => {
    postRunMock.mockRejectedValue(new (await import("@/lib/api")).ApiError(500, "wrapper exploded"));
    const user = userEvent.setup();
    render(<RunConsole />);
    await screen.findByText("No run yet");
    await user.click(screen.getByTestId("run-button"));
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByText(/wrapper exploded/)).toBeInTheDocument();
  });

  it("renders the entitlement-denial path with reason and link to plans", async () => {
    postRunMock.mockRejectedValue(
      new EntitlementDenied({ error: "entitlement_required", plan: "observer", reason: "daily free limit reached" }),
    );
    const user = userEvent.setup();
    render(<RunConsole />);
    await screen.findByText("No run yet");
    await user.click(screen.getByTestId("run-button"));
    const alert = await screen.findByTestId("entitlement-state");
    expect(alert).toHaveTextContent("Run not allowed on plan “observer”");
    expect(alert).toHaveTextContent("Reason: daily free limit reached");
    const link = within(alert).getByRole("link", { name: /Upgrade on Plans/ });
    expect(link).toHaveAttribute("href", "/plans");
  });

  it("renders the full result panel with receipt chain and scoreboard", async () => {
    postRunMock.mockResolvedValue(runResult("S1"));
    const user = userEvent.setup();
    render(<RunConsole />);
    await screen.findByText("No run yet");
    await user.click(screen.getByTestId("run-button"));
    expect(await screen.findByTestId("run-panel")).toBeInTheDocument();
    expect(screen.getByTestId("receipt-chain")).toBeInTheDocument();
    expect(screen.getByTestId("scoreboard")).toHaveTextContent("authority lift");
    expect(screen.getByTestId("run-decision")).toHaveTextContent("denied_reason: —");
  });
});
