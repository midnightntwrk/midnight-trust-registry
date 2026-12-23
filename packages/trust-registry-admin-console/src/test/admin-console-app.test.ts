// @vitest-environment happy-dom
import { describe, expect, it, vi } from "vitest";

import { createAdminConsoleApp } from "../app.js";

const counts = () => ({
  proposed: 0,
  authorized: 0,
  active: 0,
  suspended: 0,
  revoked: 0,
  superseded: 0,
  archived: 0,
});

const auditor = {
  label: "compliance",
  authorization: {
    authorizationId: "auth:auditor:compliance",
    registryId: "registry:local",
    role: "auditor",
    subjectDid: "did:midnight:testnet:auditor",
    resourceType: "request-profile",
    resourceId: `tr:request-resource:v1:${"a".repeat(64)}`,
    policyId: "policy:local",
    trustLevel: "approved",
    status: "active",
    proposedAt: "2026-10-08T00:00:00Z",
    activeFrom: "2026-10-08T01:00:00Z",
  },
  evidence: {
    epoch: { epochId: "epoch:1", stateRoot: "state-root" },
  },
};

describe("admin console browser handlers", () => {
  it("renders registry and record labels as text", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const registryLabel = 'R&D &copy; <em>West</em> "Core"';
    const label = "Compliance <em>Internal</em> 'Operations'";
    const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/health") return Response.json({ status: "ok", sourceMode: "workspace", registryId: "registry:local" });
      if (path === "/v1/registry/summary") return Response.json({ registryId: "registry:local", registryLabel,
        issuerCounts: counts(), verifierCounts: counts(), auditorCounts: { ...counts(), active: 1 }, recognitionCounts: counts() });
      return Response.json({ entries: path === "/v1/authorizations/auditor" ? [{ ...auditor, label }] : [] });
    });
    createAdminConsoleApp(root, { initialUrl: new URL("http://127.0.0.1:4173/?apiBase=http://127.0.0.1:4400"),
      storage: window.localStorage, fetchImpl: fetchImpl as typeof fetch, confirm: () => false });
    await vi.waitFor(() => expect(root.querySelector(".registry-context strong")?.textContent).toBe(registryLabel));
    expect(root.querySelector(".card h3")?.textContent).toBe(label);
    expect(root.querySelector(".card h3")?.children).toHaveLength(0);
  });

  it("keeps DID sign-in in Settings as identity, not governance authority", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const now = Date.parse("2026-11-15T00:00:00.000Z");
    const origin = "http://127.0.0.1:4173";
    const actorDid = `did:midnight:undeployed:${"ab".repeat(32)}`;
    const actorKeyId = `${actorDid}#auth-1`;
    const challenge = { version: "tr-actor-authentication-v1", registryId: "registry:local",
      genesisHash: `0x${"11".repeat(32)}`, contractAddress: `0x${"22".repeat(32)}`,
      origin, purpose: "maintainer-session", actorDid, actorKeyId,
      nonce: `0x${"33".repeat(32)}`, issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 120_000).toISOString() };
    const token = `trsa_${"a".repeat(43)}`;
    const requests: string[] = [];
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      requests.push(`${init?.method ?? "GET"} ${path}`);
      if (path === "/health") return Response.json({ status: "ok", sourceMode: "workspace", registryId: "registry:local" });
      if (path === "/v1/registry/summary") return Response.json({ registryId: "registry:local",
        registryLabel: "local", currentEpochId: "epoch:1", issuerCounts: counts(),
        verifierCounts: counts(), auditorCounts: counts(), recognitionCounts: counts() });
      if (path.endsWith("/challenges")) return Response.json(challenge);
      if (path.endsWith("/sessions")) return Response.json({ actorDid, actorKeyId,
        purpose: "maintainer-session", accessToken: token, expiresAt: new Date(now + 900_000).toISOString() });
      if (path.endsWith("/session") && init?.method === "DELETE") return new Response(null, { status: 204 });
      return Response.json({ entries: [] });
    });
    createAdminConsoleApp(root, { initialUrl: new URL(`${origin}/admin/`),
      storage: window.localStorage, fetchImpl: fetchImpl as typeof fetch, clock: () => now,
      confirm: () => false,
      didSigner: { getIdentity: async () => ({ actorDid, actorKeyId }),
        signDigest: async () => ({ keyId: actorKeyId, algorithm: "jubjub-schnorr", value: `0x${"aa".repeat(96)}` }) } });
    await vi.waitFor(() => expect(root.querySelector<HTMLButtonElement>("[data-did-sign-in]")?.disabled).toBe(false));
    expect(root.querySelector("#workspace-settings")?.textContent).toContain("does not grant a maintainer role");
    root.querySelector<HTMLButtonElement>("[data-did-sign-in]")!.click();
    await vi.waitFor(() => expect(root.querySelector("[data-did-sign-out]")).not.toBeNull());
    expect(root.querySelector("#workspace-settings")?.textContent).toContain(actorDid);
    expect(root.innerHTML).not.toContain(token);
    expect(requests).toContain("POST /v1/actor-authentication/challenges");
    expect(requests).toContain("POST /v1/actor-authentication/sessions");
    root.querySelector<HTMLButtonElement>("[data-did-sign-out]")!.click();
    await vi.waitFor(() => expect(root.querySelector("[data-did-sign-in]")).not.toBeNull());
    expect(requests).toContain("DELETE /v1/actor-authentication/session");
  });

  it("hides fixture shortcut actions unless local demo mode is explicit", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    let sourceMode = "workspace";
    const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/health") return Response.json({ status: "ok", sourceMode, registryId: "registry:local" });
      if (path === "/v1/registry/summary") return Response.json({ registryLabel: "local", currentEpochId: "epoch:1",
        issuerCounts: counts(), verifierCounts: counts(), auditorCounts: { ...counts(), active: 1 }, recognitionCounts: counts() });
      return Response.json({ entries: path === "/v1/authorizations/auditor" ? [auditor] : [] });
    });
    const renderAt = async (url: string) => {
      createAdminConsoleApp(root, { initialUrl: new URL(url), storage: window.localStorage,
        fetchImpl: fetchImpl as typeof fetch, confirm: () => true });
      await vi.waitFor(() => expect(root.textContent).toContain("compliance"));
    };
    await renderAt("http://127.0.0.1:4173/?apiBase=http://127.0.0.1:4400");
    expect(root.querySelector("[data-action]")).toBeNull();
    expect(root.querySelector("#task-epoch")).toBeNull();
    expect(root.textContent).toContain("1 of 1 record shown");
    expect(root.querySelector(".review-filters")?.textContent).toContain("Browse registry records");
    expect(root.querySelector(".review-checks")?.textContent).toContain("The applicant's digital identity is listed, but key control is not verified here");
    expect(root.querySelector(".review-checks")?.textContent).toContain("Sign-in is not a vote");
    expect(root.querySelector(".column-header")?.textContent).toContain("1 item");
    await renderAt("http://127.0.0.1:4173/?demo=1&apiBase=http://127.0.0.1:4400");
    expect(root.querySelector("[data-action]")).not.toBeNull();
    expect(root.querySelector("#workspace-settings [data-action]")).not.toBeNull();
    expect(root.querySelector("#selected-record-detail [data-action]")).toBeNull();
    expect(root.querySelector("#workspace-settings #task-epoch")).not.toBeNull();
    expect(root.querySelector(".advanced-workflows #task-epoch")).toBeNull();
    sourceMode = "snapshot";
    await renderAt("http://127.0.0.1:4173/?demo=1&apiBase=http://127.0.0.1:4400");
    expect(root.querySelector("[data-action], #task-epoch, #task-signed-intent")).toBeNull();
    sourceMode = "workspace";
    await renderAt("https://registry.example/?demo=1&apiBase=http://127.0.0.1:4400");
    expect(root.querySelector("[data-action]")).toBeNull();
  });
  it("renders untrusted ledger labels and API errors as text, not markup", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const injected = `<img src=x onerror="window.__trInjected=true">`;
    let failHealth = false;
    const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/health") return failHealth
        ? Response.json({ title: "unavailable", detail: injected }, { status: 503 })
        : Response.json({ status: "ok", sourceMode: "local-ledger", registryId: "registry:local",
          localPlanSha256: "a".repeat(64), finalizedBlockHash: `0x${"b".repeat(64)}`,
          generatedAt: "2026-10-25T00:00:00Z" });
      if (path === "/v1/registry/summary") return Response.json({
        issuerCounts: counts(), verifierCounts: counts(), auditorCounts: counts(), recognitionCounts: counts(),
        registryLabel: injected, registryId: "registry:local", policyId: "policy:local",
        currentEpochId: "epoch:local:1", epochCount: 1,
      });
      return Response.json({ entries: [] });
    });
    createAdminConsoleApp(root, {
      initialUrl: new URL("http://127.0.0.1:4173/?apiBase=http://127.0.0.1:4400"),
      storage: window.localStorage, fetchImpl: fetchImpl as typeof fetch, confirm: () => false,
    });
    await vi.waitFor(() => expect(root.textContent).toContain(injected));
    expect(root.querySelector("img[src='x']")).toBeNull();
    expect(root.querySelector("[data-source-state='local-ledger']")?.textContent)
      .toContain("not independently verified finality");
    expect(root.querySelector(".source-time")?.textContent).toContain("browser clock");
    expect(root.querySelector(".source-time time")?.getAttribute("datetime")).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(root.querySelector(".source-time time")?.textContent).toContain("UTC");
    expect(root.querySelector("#workspace-settings")?.textContent).toContain("Last checked in this browser");
    expect(root.querySelector("#workspace-settings time")?.textContent).toContain("UTC");
    failHealth = true;
    root.querySelector<HTMLButtonElement>("[data-refresh]")!.focus();
    root.querySelector<HTMLButtonElement>("[data-refresh]")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain(`unavailable: ${injected}`));
    expect(root.querySelector("img[src='x']")).toBeNull();
    expect(root.querySelector("[data-source-state='unavailable']")?.textContent)
      .toContain("No current registry data");
    expect(document.activeElement).toBe(root.querySelector("[data-refresh]"));
  });

  it("removes governance controls when API health becomes unavailable", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    let healthy = true;
    const paths: string[] = [];
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      paths.push(`${init?.method ?? "GET"} ${path}`);
      if (path === "/health") return healthy
        ? Response.json({ status: "ok", sourceMode: "workspace", registryId: "registry:local" })
        : Response.json({ title: "unavailable", detail: "ledger read failed" }, { status: 503 });
      if (path === "/v1/registry/mutation-context") return Response.json({
        registryId: "registry:local", expectedEpochId: "epoch:local:1",
        expectedWorkspaceCommitment: `0x${"a".repeat(64)}`,
      });
      if (path === "/v1/registry/summary") return Response.json({
        issuerCounts: counts(), verifierCounts: counts(), auditorCounts: counts(), recognitionCounts: counts(),
        registryLabel: "local", registryId: "registry:local", policyId: "policy:local",
        currentEpochId: "epoch:local:1", epochCount: 1,
      });
      return Response.json({ entries: [] });
    });
    createAdminConsoleApp(root, {
      initialUrl: new URL("http://127.0.0.1:4173/?apiBase=http://127.0.0.1:4400"),
      demoMode: true,
      storage: window.localStorage, fetchImpl: fetchImpl as typeof fetch, confirm: () => true,
    });
    await vi.waitFor(() => expect(root.querySelector("[data-proposal-prepare]")).not.toBeNull());
    expect(root.querySelector("[data-policy-prepare-thresholds]")).not.toBeNull();
    root.querySelector<HTMLButtonElement>("[data-signed-context]")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain(`0x${"a".repeat(64)}`));
    healthy = false;
    root.querySelector<HTMLButtonElement>("[data-refresh]")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain("ledger read failed"));
    expect(root.querySelector("[data-proposal-prepare]")).toBeNull();
    expect(root.querySelector("[data-policy-prepare-thresholds]")).toBeNull();
    expect(root.querySelector("[data-signed-context]")).toBeNull();
    expect(root.querySelector("[data-epoch-form]")).toBeNull();
    healthy = true;
    root.querySelector<HTMLButtonElement>("[data-refresh]")!.click();
    await vi.waitFor(() => expect(root.querySelector("[data-signed-context]")).not.toBeNull());
    expect(root.textContent).not.toContain(`0x${"a".repeat(64)}`);
    expect(root.querySelector<HTMLButtonElement>("[data-signed-submit] button")?.disabled).toBe(true);
    expect(paths.every((path) => path.startsWith("GET "))).toBe(true);
  });
  it("uses exact-ID lookup without exposing fixture controls on a local ledger", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const paths: string[] = [];
    let releaseLookup: (() => void) | undefined;
    const pendingLookup = new Promise<void>((resolve) => { releaseLookup = resolve; });
    const health = { status: "ok", sourceMode: "local-ledger", registryId: "registry:local",
      localPlanSha256: "a".repeat(64), finalizedBlockHash: `0x${"b".repeat(64)}`,
      generatedAt: "2026-10-25T00:00:00Z" };
    const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      paths.push(path);
      if (path === "/health") return Response.json(health);
      if (path === "/v1/registry/summary") return Response.json({
        issuerCounts: counts(), verifierCounts: counts(), auditorCounts: counts(), recognitionCounts: counts(),
        registryLabel: "local", registryId: "registry:local", policyId: "policy:local",
        currentEpochId: "epoch:local:1", epochCount: 1,
      });
      if (path === "/v1/authorizations/auditor/auth%3Aauditor%3Acompliance") {
        await pendingLookup;
        return Response.json(auditor);
      }
      return Response.json({ status: 503, detail: "list unavailable" }, { status: 503 });
    });
    createAdminConsoleApp(root, {
      initialUrl: new URL("http://127.0.0.1:4173/?apiBase=http://127.0.0.1:4400"),
      storage: window.localStorage, fetchImpl: fetchImpl as typeof fetch, confirm: () => false,
    });
    await vi.waitFor(() => expect(root.querySelector("[data-current-lookup]")).not.toBeNull());
    root.querySelector<HTMLFormElement>("[data-current-lookup]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    expect(root.textContent).toContain("Enter the exact current authorization or recognition ID");
    expect(root.querySelector("[data-source-state='local-ledger']")?.textContent)
      .toContain("Current local-ledger API response");
    expect(root.querySelector("[data-action]")).toBeNull();
    expect(root.querySelector("[data-epoch-form]")).toBeNull();
    expect(root.querySelector("[data-signed-context]")).toBeNull();
    const target = root.querySelector<HTMLSelectElement>("[data-current-target]")!;
    target.value = "auditor";
    target.dispatchEvent(new Event("change", { bubbles: true }));
    const id = root.querySelector<HTMLInputElement>("[data-current-id]")!;
    id.value = "auth:auditor:compliance";
    id.dispatchEvent(new Event("input", { bubbles: true }));
    root.querySelector<HTMLFormElement>("[data-current-lookup]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(paths).toContain("/v1/authorizations/auditor/auth%3Aauditor%3Acompliance"));
    const changed = root.querySelector<HTMLInputElement>("[data-current-id]")!;
    changed.value = "auth:auditor:other";
    changed.dispatchEvent(new Event("input", { bubbles: true }));
    releaseLookup?.();
    await vi.waitFor(() => expect(root.textContent).toContain("Lookup changed"));
    expect(root.textContent).not.toContain(auditor.authorization.resourceId);
    expect(paths.filter((path) => path.startsWith("/v1/authorizations/"))).toEqual([
      "/v1/authorizations/auditor/auth%3Aauditor%3Acompliance",
    ]);
  });
  it("uses the API origin when served from the packaged admin path", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const fetchImpl = vi.fn(async (_input: RequestInfo | URL): Promise<Response> => Response.json({}));
    createAdminConsoleApp(root, {
      initialUrl: new URL("https://registry.example/admin/?apiBase=https://outside.example"),
      storage: window.localStorage,
      fetchImpl: fetchImpl as typeof fetch,
      confirm: () => false,
    });
    const input = root.querySelector<HTMLInputElement>("[data-api-base-form] [name='apiBase']");
    expect(input?.value).toBe("https://registry.example");
    expect(input?.disabled).toBe(true);
    expect(root.querySelector<HTMLButtonElement>("[data-api-base-form] button[type='submit']")?.disabled).toBe(true);
    await vi.waitFor(() => expect(fetchImpl).toHaveBeenCalled());
    expect(fetchImpl.mock.calls.every(([url]) => String(url).startsWith("https://registry.example/"))).toBe(true);
  });

  it("loads auditor cards and confirms actions and epoch publication before POST", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const confirm = vi.fn(() => false);
    const postedPaths: string[] = [];
    const postedBodies: (string | undefined)[] = [];
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/health") return Response.json({ status: "ok", sourceMode: "workspace", registryId: "registry:local" });
      if (init?.method === "POST") {
        postedPaths.push(path);
        postedBodies.push(init.body?.toString());
        return Response.json({
          recordKind: "epoch",
          epoch: { epochId: "epoch:2" },
        });
      }
      if (path === "/v1/registry/summary") {
        return Response.json({
          issuerCounts: counts(),
          verifierCounts: counts(),
          auditorCounts: { ...counts(), active: 1 },
          recognitionCounts: counts(),
          currentEpochId: "epoch:1",
          registryLabel: "local",
          registryId: "registry:local",
          registryDid: "did:midnight:testnet:registry",
          policyId: "policy:local",
          epochCount: 1,
        });
      }
      return Response.json({ entries: path === "/v1/authorizations/auditor" ? [auditor] : [] });
    });
    createAdminConsoleApp(root, {
      initialUrl: new URL("http://127.0.0.1:4173/?apiBase=http://127.0.0.1:4400"),
      demoMode: true,
      storage: window.localStorage,
      fetchImpl: fetchImpl as typeof fetch,
      confirm,
    });

    await vi.waitFor(() => expect(root.textContent).toContain(auditor.authorization.resourceId));
    const query = root.querySelector<HTMLInputElement>("[data-review-query]")!;
    query.focus();
    query.value = "not-a-record";
    query.dispatchEvent(new Event("input", { bubbles: true }));
    expect(root.textContent).toContain("No records match these filters");
    expect(root.querySelector("[data-select-key]")).toBeNull();
    expect(root.querySelector(".detail-panel")?.textContent).toContain("Select a record");
    const matchingQuery = root.querySelector<HTMLInputElement>("[data-review-query]")!;
    matchingQuery.value = "compliance";
    matchingQuery.dispatchEvent(new Event("input", { bubbles: true }));
    expect(root.querySelector("[data-select-key]")).not.toBeNull();
    expect(document.activeElement).toBe(root.querySelector("[data-review-query]"));
    const status = root.querySelector<HTMLSelectElement>("[data-review-status]")!;
    status.value = "proposed";
    status.dispatchEvent(new Event("change", { bubbles: true }));
    expect(root.textContent).toContain("No records match these filters");
    const allStatus = root.querySelector<HTMLSelectElement>("[data-review-status]")!;
    allStatus.value = "all";
    allStatus.dispatchEvent(new Event("change", { bubbles: true }));
    root.querySelector<HTMLButtonElement>("[data-action='suspend']")!.click();
    await vi.waitFor(() => expect(confirm).toHaveBeenCalledWith(
      expect.stringContaining("Exact record: auth:auditor:compliance"),
    ));
    await vi.waitFor(() => expect(root.querySelector("[data-action='suspend']")?.hasAttribute("disabled")).toBe(false));
    expect(postedPaths).toEqual([]);

    const labelInput = root.querySelector<HTMLInputElement>("[data-epoch-label]")!;
    labelInput.value = "audit-round";
    labelInput.dispatchEvent(new Event("input", { bubbles: true }));
    root.querySelector<HTMLFormElement>("[data-epoch-form]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    expect(root.querySelector("[data-epoch-form] button")?.hasAttribute("disabled")).toBe(true);
    expect(root.querySelector("[data-action='suspend']")?.hasAttribute("disabled")).toBe(true);
    await vi.waitFor(() => expect(confirm).toHaveBeenCalledWith(
      expect.stringContaining("anchors the current state root"),
    ));
    await vi.waitFor(() => expect(root.querySelector("[data-epoch-form] button")?.hasAttribute("disabled")).toBe(false));
    expect(postedPaths).toEqual([]);
    expect(root.querySelector<HTMLInputElement>("[data-epoch-label]")?.value).toBe("audit-round");

    confirm.mockReturnValue(true);
    root.querySelector<HTMLFormElement>("[data-epoch-form]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(postedPaths).toEqual(["/v1/epochs/publish"]));
    expect(postedBodies).toEqual([JSON.stringify({ label: "audit-round" })]);
    await vi.waitFor(() => expect(root.querySelector<HTMLInputElement>("[data-epoch-label]")?.value).toBe(""));
  });

  it("prepares and submits external quorum signatures without using fixture mutation routes", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const confirm = vi.fn(() => false);
    const prepared = {
      registryId: `0x${"01".repeat(32)}`,
      authorizationId: `0x${"02".repeat(32)}`,
      policyCommitment: `0x${"03".repeat(32)}`,
      actionKind: `0x${"04".repeat(32)}`,
      actionPayloadHash: `0x${"05".repeat(32)}`,
      actionSequence: "7",
      previousLifecycleEventHash: `0x${"06".repeat(32)}`,
      evidenceHash: `0x${"07".repeat(32)}`,
    };
    const signers = [{
      keyId: `0x${"08".repeat(32)}`,
      publicKey: { x: "1", y: "2" },
      signature: "0x0102",
    }];
    const posted: { path: string; body: string | undefined }[] = [];
    let status: "proposed" | "authorized" | "active" | "suspended" | "revoked" | "archived" = "proposed";
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/health") return Response.json({ status: "ok", sourceMode: "workspace", registryId: "registry:local" });
      if (path.startsWith("/v1/governed/")) {
        if (init?.method === "POST") {
          posted.push({ path, body: init.body?.toString() });
          status = path.endsWith("/approve") ? "authorized"
            : path.endsWith("/activate") ? "active"
              : path.endsWith("/suspend") ? "suspended"
                : path.endsWith("/archive") ? "archived" : "revoked";
          return Response.json({ eventHash: `0x${"09".repeat(32)}` }, { status: 202 });
        }
        return Response.json(prepared);
      }
      if (path === "/v1/registry/summary") {
        return Response.json({
          issuerCounts: counts(), verifierCounts: counts(),
          auditorCounts: { ...counts(), [status]: 1 }, recognitionCounts: counts(),
          currentEpochId: "epoch:1", registryLabel: "local", registryId: "registry:local",
          registryDid: "did:midnight:testnet:registry", policyId: "policy:local", epochCount: 1,
        });
      }
      return Response.json({
        entries: path === "/v1/authorizations/auditor"
          ? [{ ...auditor, authorization: { ...auditor.authorization, status } }]
          : [],
      });
    });
    createAdminConsoleApp(root, {
      initialUrl: new URL("http://127.0.0.1:4173/?apiBase=http://127.0.0.1:4400"),
      storage: window.localStorage,
      fetchImpl: fetchImpl as typeof fetch,
      confirm,
    });

    await vi.waitFor(() => expect(root.querySelector("[data-governed-prepare]")).not.toBeNull());
    expect(root.querySelector(".review-filters")?.textContent).toContain("Requests awaiting action");
    expect(root.querySelector(".review-filters")?.textContent).toContain("1 source-reported request needs action");
    root.querySelector<HTMLButtonElement>("[data-governed-prepare]")!.click();
    await vi.waitFor(() => expect(root.querySelector("[data-governed-submit]")).not.toBeNull());
    expect(root.textContent).toContain(prepared.policyCommitment);
    const signerInput = root.querySelector<HTMLTextAreaElement>("[data-governed-signers]")!;
    signerInput.value = "not json";
    signerInput.dispatchEvent(new Event("input", { bubbles: true }));
    root.querySelector<HTMLFormElement>("[data-governed-submit]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(root.textContent).toContain("Signer input must be a JSON array"));
    expect(posted).toEqual([]);

    const correctedInput = root.querySelector<HTMLTextAreaElement>("[data-governed-signers]")!;
    correctedInput.value = JSON.stringify(signers);
    correctedInput.dispatchEvent(new Event("input", { bubbles: true }));
    root.querySelector<HTMLFormElement>("[data-governed-submit]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(confirm).toHaveBeenCalledWith(
      expect.stringContaining("external signatures to approve auditor"),
    ));
    expect(posted).toEqual([]);

    confirm.mockReturnValue(true);
    root.querySelector<HTMLFormElement>("[data-governed-submit]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]?.path).toBe("/v1/governed/auditor/auth%3Aauditor%3Acompliance/actions/approve");
    expect(JSON.parse(posted[0]!.body!)).toEqual({ prepared, signers });
    await vi.waitFor(() => expect(root.textContent).toContain("Compact approve accepted"));
    expect(root.querySelector("[data-governed-prepare]")?.textContent).toContain("activate");
    for (const [action, nextAction] of [
      ["activate", "suspend"], ["suspend", "revoke"], ["revoke", "archive"], ["archive", null],
    ] as const) {
      root.querySelector<HTMLButtonElement>("[data-governed-prepare]")!.click();
      await vi.waitFor(() => expect(root.querySelector("[data-governed-submit]")).not.toBeNull());
      const input = root.querySelector<HTMLTextAreaElement>("[data-governed-signers]")!;
      input.value = JSON.stringify(signers);
      input.dispatchEvent(new Event("input", { bubbles: true }));
      root.querySelector<HTMLFormElement>("[data-governed-submit]")!.dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true }),
      );
      await vi.waitFor(() => expect(posted.at(-1)?.path).toBe(
        `/v1/governed/auditor/auth%3Aauditor%3Acompliance/actions/${action}`,
      ));
      if (action === "activate") {
        await vi.waitFor(() => expect(root.querySelector('[data-governed-prepare="archive"]'))
          .not.toBeNull());
      }
      if (nextAction === null) {
        await vi.waitFor(() => expect(root.querySelector("[data-governed-prepare]")).toBeNull());
      } else {
        await vi.waitFor(() => expect(root.querySelector("[data-governed-prepare]")?.textContent)
          .toContain(nextAction));
      }
    }
    expect(posted.every((request) => !request.path.startsWith("/v1/applications/"))).toBe(true);
  });

  it("lets an operator archive a proposed auditor with a separately prepared signed action", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const requested: string[] = [];
    const posted: string[] = [];
    let status: "proposed" | "archived" = "proposed";
    const prepared = {
      registryId: `0x${"01".repeat(32)}`,
      targetId: `0x${"02".repeat(32)}`,
      policyCommitment: `0x${"03".repeat(32)}`,
      actionKind: `0x${"04".repeat(32)}`,
      actionPayloadHash: `0x${"05".repeat(32)}`,
      actionSequence: "7",
      previousLifecycleEventHash: `0x${"06".repeat(32)}`,
      evidenceHash: `0x${"07".repeat(32)}`,
    };
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/health") return Response.json({ status: "ok", sourceMode: "workspace", registryId: "registry:local" });
      if (path.startsWith("/v1/governed/")) {
        if (init?.method === "POST") {
          posted.push(path);
          status = "archived";
          return Response.json({ eventHash: `0x${"08".repeat(32)}` }, { status: 202 });
        }
        requested.push(path);
        return Response.json(prepared);
      }
      if (path === "/v1/registry/summary") {
        return Response.json({
          issuerCounts: counts(), verifierCounts: counts(),
          auditorCounts: { ...counts(), [status]: 1 }, recognitionCounts: counts(),
          currentEpochId: "epoch:1", registryLabel: "local", registryId: "registry:local",
          registryDid: "did:midnight:testnet:registry", policyId: "policy:local", epochCount: 1,
        });
      }
      return Response.json({ entries: path === "/v1/authorizations/auditor"
        ? [{ ...auditor, authorization: { ...auditor.authorization, status } }] : [] });
    });
    createAdminConsoleApp(root, {
      initialUrl: new URL("http://127.0.0.1:4173/?apiBase=http://127.0.0.1:4400"),
      storage: window.localStorage,
      fetchImpl: fetchImpl as typeof fetch,
      confirm: () => true,
    });

    await vi.waitFor(() => expect(root.querySelector("[data-governed-prepare='archive']")).not.toBeNull());
    root.querySelector<HTMLButtonElement>("[data-governed-prepare='approve']")!.click();
    await vi.waitFor(() => expect(root.querySelector("[data-governed-submit]")).not.toBeNull());
    root.querySelector<HTMLButtonElement>("[data-governed-prepare='archive']")!.click();
    await vi.waitFor(() => expect(requested.at(-1)).toBe(
      "/v1/governed/auditor/auth%3Aauditor%3Acompliance/actions/archive",
    ));
    await vi.waitFor(() => expect(root.querySelector("[data-governed-submit]")).not.toBeNull());
    const signerInput = root.querySelector<HTMLTextAreaElement>("[data-governed-signers]")!;
    signerInput.value = JSON.stringify([{
      keyId: `0x${"09".repeat(32)}`,
      publicKey: { x: "1", y: "2" },
      signature: "0x0102",
    }]);
    signerInput.dispatchEvent(new Event("input", { bubbles: true }));
    root.querySelector<HTMLFormElement>("[data-governed-submit]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(posted).toEqual([
      "/v1/governed/auditor/auth%3Aauditor%3Acompliance/actions/archive",
    ]));
    await vi.waitFor(() => expect(root.textContent).toContain("Archived"));
    expect(root.querySelector("[data-governed-prepare='approve']")).toBeNull();
  });

  it("prepares a redacted issuer proposal and invalidates stale evidence before external signing", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    window.localStorage.clear();
    const prepared = {
      registryId: `0x${"01".repeat(32)}`,
      authorizationId: `0x${"02".repeat(32)}`,
      policyCommitment: `0x${"03".repeat(32)}`,
      policyVersion: "1",
      actionKind: `0x${"04".repeat(32)}`,
      actionPayloadHash: `0x${"05".repeat(32)}`,
      actionSequence: "7",
      evidenceHash: `0x${"06".repeat(32)}`,
      statusPolicyBindingCommitment: `0x${"07".repeat(32)}`,
      evidenceVerifierAuthorizationId: `0x${"08".repeat(32)}`,
      evidenceVerifierKeyIdCommitment: `0x${"09".repeat(32)}`,
    };
    const evidence = {
      envelope: {
        version: "tr-application-evidence-v1", registryId: "registry:local", applicationId: "application:issuer:alice",
        subjectDid: "did:midnight:testnet:alice", role: "issuer", policyId: "policy:local", policyVersion: "1",
        scopeCommitment: `0x${"aa".repeat(32)}`, governedResource: { type: "schema", id: "schema:alice" },
        evidenceVerifierDid: "did:midnight:testnet:verifier", verifiedAt: "2026-10-13T00:00:00Z",
        expiresAt: "2026-10-13T01:00:00Z", challengeHash: `0x${"bb".repeat(32)}`,
        presentationHash: `0x${"cc".repeat(32)}`, claimsCommitment: `0x${"dd".repeat(32)}`,
        statusDecisionCommitment: `0x${"ee".repeat(32)}`,
      },
      commitment: `0x${"ee".repeat(32)}`,
      signature: { keyId: "did:midnight:testnet:verifier#assertion-1", algorithm: "jubjub-schnorr", value: "0x0102" },
    };
    const signers = [{ keyId: `0x${"0a".repeat(32)}`, publicKey: { x: "1", y: "2" }, signature: "0x0102" }];
    const verifierSignature = "0x0304";
    const posted: { path: string; body: unknown }[] = [];
    let available = false;
    let observed = false;
    let uncertain = false;
    let transportFailure = false;
    let serverFailure = false;
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/health") return Response.json({ status: "ok", sourceMode: "workspace", registryId: "registry:local" });
      if (path.endsWith("/proposal/prepare")) {
        posted.push({ path, body: JSON.parse(String(init?.body)) });
        return available
          ? Response.json(prepared)
          : Response.json({ status: 503, title: "governed proposal unavailable" }, { status: 503 });
      }
      if (path.endsWith("/proposal/submit")) {
        posted.push({ path, body: JSON.parse(String(init?.body)) });
        if (transportFailure) throw new Error("connection dropped");
        if (serverFailure) return Response.json({ status: 500, detail: "operator host failed after submit" }, { status: 500 });
        if (uncertain) return Response.json({
          type: "https://example.test/problems/proposal-submission-uncertain",
          status: 503,
          detail: "The proposal may have reached Compact. Resolve before retrying.",
        }, { status: 503 });
        return Response.json({ eventHash: `0x${"0b".repeat(32)}` }, { status: 202 });
      }
      if (path.endsWith("/proposal/resolve")) {
        posted.push({ path, body: JSON.parse(String(init?.body)) });
        return Response.json(observed
          ? { state: "observed", eventHash: `0x${"0b".repeat(32)}` }
          : { state: "not-observed" });
      }
      if (path === "/v1/registry/summary") {
        return Response.json({
          issuerCounts: counts(), verifierCounts: counts(), auditorCounts: counts(), recognitionCounts: counts(),
          currentEpochId: "epoch:1", registryLabel: "local", registryId: "registry:local",
          registryDid: "did:midnight:testnet:registry", policyId: "policy:local", epochCount: 1,
        });
      }
      return Response.json({ entries: [] });
    });
    createAdminConsoleApp(root, {
      initialUrl: new URL("http://127.0.0.1:4173/?apiBase=http://127.0.0.1:4400"),
      storage: window.localStorage,
      fetchImpl: fetchImpl as typeof fetch,
      confirm: () => true,
    });
    await vi.waitFor(() => expect(root.querySelector("[data-proposal-prepare] button")?.hasAttribute("disabled")).toBe(false));

    const setInput = (selector: string, value: string) => {
      const input = root.querySelector<HTMLInputElement | HTMLTextAreaElement>(selector)!;
      input.value = value;
      input.dispatchEvent(new Event("input", { bubbles: true }));
    };
    const prepare = () => root.querySelector<HTMLFormElement>("[data-proposal-prepare]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );

    setInput("[data-proposal-id]", "issuer:alice");
    setInput("[data-proposal-evidence]", JSON.stringify({ ...evidence, verifiablePresentation: { secret: "private" } }));
    prepare();
    await vi.waitFor(() => expect(root.textContent).toContain("without raw VC/VP fields"));
    expect(posted).toEqual([]);
    setInput("[data-proposal-evidence]", JSON.stringify({
      ...evidence,
      envelope: { ...evidence.envelope, claimsCommitment: { secret: "private" } },
    }));
    prepare();
    await vi.waitFor(() => expect(root.textContent).toContain("without raw VC/VP fields"));
    expect(posted).toEqual([]);
    setInput("[data-proposal-evidence]", JSON.stringify(evidence));
    prepare();
    await vi.waitFor(() => expect(root.textContent).toContain("governed proposal unavailable"));
    expect(root.querySelector("[data-proposal-submit]")).toBeNull();

    available = true;
    prepare();
    await vi.waitFor(() => expect(root.querySelector("[data-proposal-submit]")).not.toBeNull());
    expect(root.textContent).toContain(prepared.policyCommitment);
    const changedEvidence = {
      ...evidence,
      envelope: { ...evidence.envelope, presentationHash: `0x${"ff".repeat(32)}` },
    };
    setInput("[data-proposal-evidence]", JSON.stringify(changedEvidence));
    expect(root.querySelector("[data-proposal-submit]")).toBeNull();
    prepare();
    await vi.waitFor(() => expect(root.querySelector("[data-proposal-submit]")).not.toBeNull());

    setInput("[data-proposal-signers]", JSON.stringify([{ ...signers[0], privateKey: "must-not-leave-browser" }]));
    setInput("[data-proposal-verifier-signature]", verifierSignature);
    root.querySelector<HTMLFormElement>("[data-proposal-submit]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(root.textContent).toContain("External signer must contain only"));
    expect(posted.every((request) => !request.path.endsWith("/proposal/submit"))).toBe(true);
    setInput("[data-proposal-signers]", JSON.stringify(signers));
    setInput("[data-proposal-verifier-signature]", verifierSignature);
    root.querySelector<HTMLFormElement>("[data-proposal-submit]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(posted.at(-1)?.path).toBe("/v1/governed/issuer/issuer%3Aalice/proposal/submit"));
    expect(posted.at(-1)?.body).toEqual({
      evidence: changedEvidence, prepared, signers, evidenceVerifierSignature: verifierSignature,
    });
    await vi.waitFor(() => expect(root.textContent).toContain("Compact issuer proposal accepted"));
    expect(window.localStorage.getItem("trust-registry.admin.api-base")).toBeNull();
    expect(window.localStorage.length).toBe(0);
    expect(root.querySelector("[data-proposal-submit]")).toBeNull();
    expect(root.querySelector<HTMLInputElement>("[data-proposal-id]")?.value).toBe("issuer:alice");
    expect(root.querySelector<HTMLTextAreaElement>("[data-proposal-evidence]")?.value).toBe(JSON.stringify(changedEvidence));
    expect(root.querySelector("[data-proposal-signers]")).toBeNull();
    root.querySelector<HTMLButtonElement>("[data-proposal-resolve]")!.click();
    await vi.waitFor(() => expect(posted.at(-1)?.path).toBe("/v1/governed/issuer/issuer%3Aalice/proposal/resolve"));
    expect(posted.at(-1)?.body).toEqual({ evidence: changedEvidence });
    await vi.waitFor(() => expect(root.textContent).toContain("Proposal not observed"));

    const selectRole = (role: string) => {
      const selector = root.querySelector<HTMLSelectElement>("[data-proposal-role]")!;
      selector.value = role;
      selector.dispatchEvent(new Event("change", { bubbles: true }));
    };
    expect(Array.from(root.querySelector<HTMLSelectElement>("[data-proposal-role]")!.options)
      .map((option) => option.value)).toEqual(["issuer", "verifier", "auditor", "maintainer"]);
    selectRole("verifier");
    setInput("[data-proposal-id]", "verifier:bob");
    setInput("[data-proposal-evidence]", JSON.stringify(evidence));
    prepare();
    await vi.waitFor(() => expect(root.textContent).toContain("evidence role must match"));
    expect(posted.filter((request) => request.path.endsWith("/proposal/prepare"))).toHaveLength(3);

    const verifierEvidence = { ...evidence, envelope: { ...evidence.envelope, role: "verifier" } };
    setInput("[data-proposal-evidence]", JSON.stringify(verifierEvidence));
    root.querySelector<HTMLButtonElement>("[data-proposal-resolve]")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain("do not resubmit automatically"));
    expect(posted.at(-1)?.path).toBe("/v1/governed/verifier/verifier%3Abob/proposal/resolve");
    expect(posted.at(-1)?.body).toEqual({ evidence: verifierEvidence });
    observed = true;
    root.querySelector<HTMLButtonElement>("[data-proposal-resolve]")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain("Compact verifier proposal observed"));

    prepare();
    await vi.waitFor(() => expect(root.querySelector("[data-proposal-submit]")).not.toBeNull());
    selectRole("auditor");
    expect(root.querySelector("[data-proposal-submit]")).toBeNull();
    selectRole("verifier");
    prepare();
    await vi.waitFor(() => expect(root.querySelector("[data-proposal-submit]")).not.toBeNull());
    setInput("[data-proposal-signers]", JSON.stringify(signers));
    setInput("[data-proposal-verifier-signature]", verifierSignature);
    root.querySelector<HTMLFormElement>("[data-proposal-submit]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(posted.at(-1)?.path).toBe("/v1/governed/verifier/verifier%3Abob/proposal/submit"));
    await vi.waitFor(() => expect(root.textContent).toContain("Compact verifier proposal accepted"));

    uncertain = true;
    observed = false;
    prepare();
    await vi.waitFor(() => expect(root.querySelector("[data-proposal-submit]")).not.toBeNull());
    setInput("[data-proposal-signers]", JSON.stringify(signers));
    setInput("[data-proposal-verifier-signature]", verifierSignature);
    root.querySelector<HTMLFormElement>("[data-proposal-submit]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(root.textContent).toContain("Resolve before retrying"));
    expect(root.querySelector("[data-proposal-submit]")).toBeNull();
    expect(root.querySelector<HTMLInputElement>("[data-proposal-id]")?.value).toBe("verifier:bob");
    expect(root.querySelector<HTMLTextAreaElement>("[data-proposal-evidence]")?.value).toBe(JSON.stringify(verifierEvidence));
    root.querySelector<HTMLButtonElement>("[data-proposal-resolve]")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain("Proposal not observed"));
    expect(posted.at(-1)?.body).toEqual({ evidence: verifierEvidence });

    uncertain = false;
    transportFailure = true;
    prepare();
    await vi.waitFor(() => expect(root.querySelector("[data-proposal-submit]")).not.toBeNull());
    setInput("[data-proposal-signers]", JSON.stringify(signers));
    setInput("[data-proposal-verifier-signature]", verifierSignature);
    root.querySelector<HTMLFormElement>("[data-proposal-submit]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(root.textContent).toContain("Submission outcome is unknown"));
    expect(root.querySelector("[data-proposal-submit]")).toBeNull();

    transportFailure = false;
    serverFailure = true;
    prepare();
    await vi.waitFor(() => expect(root.querySelector("[data-proposal-submit]")).not.toBeNull());
    setInput("[data-proposal-signers]", JSON.stringify(signers));
    setInput("[data-proposal-verifier-signature]", verifierSignature);
    root.querySelector<HTMLFormElement>("[data-proposal-submit]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.waitFor(() => expect(root.textContent).toContain("operator host failed after submit"));
    expect(root.querySelector("[data-proposal-submit]")).toBeNull();
  }, 15_000);
});
