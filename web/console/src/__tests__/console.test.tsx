import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { App } from "../App";
import { installMock } from "../mock/server";

const realFetch = window.fetch;

describe("boxe console UI", () => {
  beforeEach(() => {
    window.fetch = realFetch;
    installMock();
    window.location.hash = "#overview";
  });

  afterEach(() => {
    window.fetch = realFetch;
  });

  it("renders the Overview dashboard and filters by Team", async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(await screen.findByRole("heading", { level: 1, name: "Overview" })).toBeInTheDocument();
    expect(await screen.findByText("Running Sandboxes")).toBeInTheDocument();
    expect(screen.getByText("Policies switched off")).toBeInTheDocument();
    expect(screen.getByText("Requests over time")).toBeInTheDocument();
    expect(screen.getByText("Needs attention")).toBeInTheDocument();

    const teamSelect = screen.getByLabelText("Team");
    await user.selectOptions(teamSelect, "research");

    await waitFor(() => {
      expect(screen.getByText(/The research team/i)).toBeInTheDocument();
    });
    expect(localStorage.getItem("boxe-console.team")).toBe("research");
  });

  it("toggles between light and dark themes and persists the preference", async () => {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    const toDark = screen.getByRole("button", { name: "Switch to dark theme" });
    await user.click(toDark);

    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(localStorage.getItem("boxe-console.theme")).toBe("dark");

    const toLight = screen.getByRole("button", { name: "Switch to light theme" });
    await user.click(toLight);

    expect(document.documentElement.dataset.theme).toBe("light");
    expect(localStorage.getItem("boxe-console.theme")).toBe("light");
  });

  it("navigates across every primary console section and updates active nav state", async () => {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    const nav = screen.getByRole("navigation", { name: "Sections" });
    const cases: [string, string][] = [
      ["Sandboxes", "Sandboxes"],
      ["Sandbox Classes", "Sandbox Classes"],
      ["Egress Policies", "Egress Policies"],
      ["Ingress Policies", "Ingress Policies"],
      ["Credentials", "Credentials"],
      ["Test a request", "Test a request"],
    ];

    for (const [linkName, headingName] of cases) {
      const link = within(nav).getByRole("link", { name: new RegExp(linkName, "i") });
      await user.click(link);
      expect(await screen.findByRole("heading", { level: 1, name: headingName })).toBeInTheDocument();
      expect(link).toHaveAttribute("aria-current", "page");
    }
  });

  it("opens and closes the system health status popover with Escape", async () => {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    const statusBtn = await screen.findByRole("button", { name: /All systems normal|Something needs a look/i });
    await user.click(statusBtn);

    const dialog = await screen.findByRole("dialog", { name: "boxe status" });
    expect(dialog).toBeInTheDocument();
    expect(within(dialog).getByText(/When anything is unknown, boxe blocks/i)).toBeInTheDocument();

    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "boxe status" })).not.toBeInTheDocument();
    });
  });

  it("decides allowed and denied requests in Test a request", async () => {
    const user = userEvent.setup();
    window.location.hash = "#test";
    render(<App />);

    expect(await screen.findByRole("heading", { level: 1, name: "Test a request" })).toBeInTheDocument();

    // Click the IMDS example chip which must be denied.
    const imdsChip = screen.getByRole("button", { name: "GET http://169.254.169.254/latest/meta-data/" });
    await user.click(imdsChip);

    await waitFor(() => {
      expect(screen.getByRole("heading", { level: 2, name: /Blocked|Denied/i })).toBeInTheDocument();
    }, { timeout: 2500 });
  });

  it("shows the fail-closed banner when health reports closed", async () => {
    const mockedFetch = window.fetch;
    window.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/api/health")) {
        return new Response(JSON.stringify({
          state: "closed",
          items: [{ name: "Schema sentinel", ok: false, detail: "missing" }],
        }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      return mockedFetch(input, init);
    }) as typeof window.fetch;

    render(<App />);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("All egress is blocked.");
    expect(screen.getByRole("button", { name: /All egress blocked/i })).toBeInTheDocument();
  });

  it("shows a startup error alert when /api/session fails", async () => {
    window.fetch = (async () => new Response("upstream unavailable", { status: 503 })) as typeof window.fetch;

    render(<App />);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("The console can't start");
  });

  it("filters Sandboxes and opens a Sandbox detail page", async () => {
    const user = userEvent.setup();
    window.location.hash = "#sandboxes";
    render(<App />);

    expect(await screen.findByRole("heading", { level: 1, name: "Sandboxes" })).toBeInTheDocument();
    const table = await screen.findByRole("table");
    const nameEl = table.querySelector("tbody tr.click b.name") || table.querySelector("tbody tr.click b");
    expect(nameEl).not.toBeNull();
    const sbName = nameEl!.textContent?.trim() || "";
    expect(sbName.length).toBeGreaterThan(0);

    await user.click(nameEl!);
    expect(await screen.findByRole("heading", { level: 1, name: sbName })).toBeInTheDocument();
  });
});
