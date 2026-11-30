// @vitest-environment happy-dom
import { describe, expect, it, vi } from "vitest";

import { canUsePrivateEvidenceHost, createApplicantPortalApp, escapeHtml } from "../app.js";

const localHealth = { status: "ok", sourceMode: "local-ledger", registryId: "registry:local",
  localPlanSha256: "a".repeat(64), finalizedBlockHash: `0x${"b".repeat(64)}`,
  generatedAt: "2026-10-25T00:00:00Z" };

describe("trust registry applicant portal app", () => {
  it("renders the API registry label as text", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const registryLabel = 'R&D &copy; <em>West</em> "Core"';
    const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/health") return Response.json({ status: "ok", sourceMode: "workspace", registryId: "registry:local" });
      if (path === "/v1/registry/summary") return Response.json({ registryLabel, registryId: "registry:local" });
      return Response.json({ entries: [] });
    });
    createApplicantPortalApp(root, { initialUrl: new URL("http://127.0.0.1:4175/"),
      storage: window.localStorage, fetchImpl: fetchImpl as typeof fetch });
    const registryLabelNode = () => [...root.querySelectorAll("#connection-details dd")]
      .find((node) => node.textContent === registryLabel);
    await vi.waitFor(() => expect(registryLabelNode()).toBeDefined());
    expect(registryLabelNode()?.children).toHaveLength(0);
  });

  it("keeps DID sign-in in Settings and does not imply a role when signed out", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/health") return Response.json({ status: "ok", sourceMode: "workspace", registryId: "registry:local" });
      if (path === "/v1/registry/summary") return Response.json({ registryLabel: "local", registryId: "registry:local" });
      return Response.json({ entries: [] });
    });
    createApplicantPortalApp(root, { initialUrl: new URL("http://127.0.0.1:4175/"),
      storage: { getItem: () => null, setItem: () => {} } as unknown as Storage,
      fetchImpl: fetchImpl as typeof fetch });
    await vi.waitFor(() => expect(root.querySelector("#portal-profile-heading")).not.toBeNull());
    expect(root.querySelector("[data-did-sign-in]")?.hasAttribute("disabled")).toBe(true);
    expect(root.querySelector("#connection-details")?.textContent).toContain("Sign-in does not grant a registry role");
    expect(root.querySelector(".content [data-did-sign-in]")).toBeNull();
  });
  it("keeps fixture shortcuts opt-in and collapses empty record categories", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/health") return Response.json({ status: "ok", sourceMode: "workspace", registryId: "registry:local" });
      if (path === "/v1/registry/summary") return Response.json({ registryLabel: "local", currentEpochId: "epoch:1" });
      return Response.json({ entries: [] });
    });
    const renderAt = async (url: string) => {
      createApplicantPortalApp(root, { initialUrl: new URL(url), storage: window.localStorage,
        fetchImpl: fetchImpl as typeof fetch });
      await vi.waitFor(() => expect(root.querySelector("#trust-records")).not.toBeNull());
    };
    await renderAt("http://127.0.0.1:4175/?apiBase=http://127.0.0.1:4400");
    expect(root.querySelector("#demo-application")).toBeNull();
    expect(root.textContent).not.toContain("credentialFamily");
    expect(root.querySelectorAll("#trust-records .lane")).toHaveLength(0);
    expect(root.textContent).toContain("No active sample records yet.");
    expect(root.querySelector(".advanced-tools")).not.toBeNull();
    await renderAt("http://127.0.0.1:4175/?demo=1&apiBase=http://127.0.0.1:4400");
    expect(root.querySelector("#demo-application")).not.toBeNull();
    expect(root.querySelector(".settings-view #demo-application")).not.toBeNull();
    expect(root.querySelector(".content #demo-application")).toBeNull();
    await renderAt("https://registry.example/?demo=1&apiBase=http://127.0.0.1:4400");
    expect(root.querySelector("#demo-application")).toBeNull();
  });
  it("keeps application forms but never renders unavailable local lists as empty trust", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/health") return Response.json(localHealth);
      return path === "/v1/registry/summary"
        ? Response.json({ registryLabel: "local", registryId: "registry:local", currentEpochId: "epoch:1" })
        : Response.json({ type: "https://registry.example/problems/local-list-projection-unavailable", status: 503 }, { status: 503 });
    });
    createApplicantPortalApp(root, {
      initialUrl: new URL("https://registry.example/applicant/"),
      storage: { getItem: () => null, setItem: () => {} } as unknown as Storage,
      fetchImpl: fetchImpl as typeof fetch,
    });
    await vi.waitFor(() => expect(root.querySelector("[data-source-state='local-ledger']")).not.toBeNull());
    expect(root.querySelector("[data-source-state='local-ledger']")?.textContent)
      .toContain("not independently verified finality");
    expect(root.querySelector(".source-panel")?.textContent).toContain("Broad lists are not offered in this mode");
    expect(root.textContent).not.toContain("Current issuer list is unavailable");
    expect(root.textContent).not.toContain("4 list(s) unavailable");
    expect(root.querySelector(".source-time")?.textContent).toContain("browser clock");
    expect(root.querySelector(".source-time time")?.getAttribute("datetime")).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(root.querySelector(".source-time time")?.textContent).toContain("UTC");
    expect(root.querySelector("#connection-details")?.textContent).toContain("Last checked in this browser");
    expect(root.querySelector("#connection-details time")?.textContent).toContain("UTC");
    expect(root.textContent).toContain("local");
    expect(root.querySelector("#current-authorization-lookup .lookup-copy")?.textContent)
      .toContain("Broad browsing is unavailable here.");
    expect(root.querySelector("#current-authorization-lookup .lookup-empty")?.textContent)
      .toContain("No record loaded yet");
    expect(root.textContent).not.toContain("No active entries in this lane yet.");
    expect(root.querySelector(".hero-overview")).toBeNull();
    expect(root.querySelector(".hero .metrics")).toBeNull();
    expect(root.querySelector("#trust-records")).toBeNull();
    expect(root.querySelector(".task-nav a")?.getAttribute("href")).toBe("#current-authorization-lookup");
    expect(root.querySelector(".hero-actions a")?.getAttribute("href")).toBe("#current-authorization-lookup");
    expect(root.querySelector("#current-authorization-lookup")?.compareDocumentPosition(root.querySelector("#governed-requests")!))
      .toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    expect(root.querySelector("[data-issuer-application-form]")).not.toBeNull();
    expect(root.querySelector("[data-current-authorization]")).not.toBeNull();
    expect(root.querySelector("[data-historical-authorization]")).toBeNull();
    expect(root.querySelector("[data-signed-submit]")).toBeNull();
    expect(root.querySelector("[data-submit-form]")).toBeNull();
  });

  it("queries exact current local scopes and rejects a substituted API result", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const subjectDid = "did:midnight:undeployed:issuer";
    const resourceId = `tr:issuer-resource:v1:${"a".repeat(64)}`;
    const recognizedAuthorityDid = "did:web:authority.example";
    let substitute = false;
    const calls: Array<{ path: string; body: unknown }> = [];
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      calls.push({ path, body: init?.body === undefined ? null : JSON.parse(String(init.body)) });
      if (path === "/health") return Response.json(localHealth);
      if (path === "/v1/registry/summary") return Response.json({ registryLabel: "local", registryId: "registry:local", currentEpochId: "epoch:1" });
      if (path === "/v1/authorizations/resolve") return Response.json({ label: "issuer", authorization: {
        registryId: "registry:local",
        role: "issuer", subjectDid: substitute ? "did:midnight:undeployed:other" : subjectDid,
        resourceId, status: "active",
      } });
      if (path === "/v1/recognitions/resolve") return Response.json({ label: "authority", recognition: {
        registryId: "registry:local",
        recognizedAuthorityDid, recognizedRegistryId: "external:registry", status: "active",
        scope: { resourceType: "credential-family", resourceId: "degree", context: { purpose: "assurance" } },
      } });
      return Response.json({ type: "https://registry.example/problems/local-list-projection-unavailable", status: 503 }, { status: 503 });
    });
    createApplicantPortalApp(root, {
      initialUrl: new URL("https://registry.example/applicant/"),
      storage: { getItem: () => null, setItem: () => {} } as unknown as Storage,
      fetchImpl: fetchImpl as typeof fetch,
    });
    await vi.waitFor(() => expect(root.querySelector("[data-current-authorization]")).not.toBeNull());
    const submitAuthorization = () => {
      const form = root.querySelector<HTMLFormElement>("[data-current-authorization]")!;
      form.querySelector<HTMLInputElement>("[name='subjectDid']")!.value = subjectDid;
      form.querySelector<HTMLInputElement>("[name='resourceId']")!.value = resourceId;
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    };
    submitAuthorization();
    await vi.waitFor(() => expect(root.querySelector("[data-current-authorization-result]")).not.toBeNull());
    expect(calls.find((call) => call.path === "/v1/authorizations/resolve")?.body)
      .toEqual({ role: "issuer", subjectDid, resourceId });
    expect(root.textContent).toContain("Unverified current API claim");

    substitute = true;
    submitAuthorization();
    await vi.waitFor(() => expect(root.textContent).toContain("does not match the requested scope"));
    expect(root.querySelector("[data-current-authorization-result]")).toBeNull();
    expect(root.querySelector("[data-source-state='local-ledger']")?.textContent)
      .toContain("Current local-ledger API response");

    const recognition = root.querySelector<HTMLFormElement>("[data-current-recognition]")!;
    recognition.querySelector<HTMLInputElement>("[name='recognizedAuthorityDid']")!.value = recognizedAuthorityDid;
    recognition.querySelector<HTMLInputElement>("[name='recognizedRegistryId']")!.value = "external:registry";
    recognition.querySelector<HTMLInputElement>("[name='scopeResourceType']")!.value = "credential-family";
    recognition.querySelector<HTMLInputElement>("[name='scopeResourceId']")!.value = "degree";
    recognition.querySelector<HTMLTextAreaElement>("[name='scopeContext']")!.value = '{"purpose":"assurance"}';
    recognition.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(root.querySelector("[data-current-recognition-result]")).not.toBeNull());
    expect(calls.find((call) => call.path === "/v1/recognitions/resolve")?.body).toEqual({
      recognizedAuthorityDid, recognizedRegistryId: "external:registry",
      scopeResourceType: "credential-family", scopeResourceId: "degree", scopeContext: { purpose: "assurance" },
    });
  });
  it("uses the API origin when served from the packaged applicant path", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const fetchImpl = vi.fn(async (_input: RequestInfo | URL): Promise<Response> => Response.json({}));
    const storage = { getItem: vi.fn(() => "https://saved.example"), setItem: vi.fn() } as unknown as Storage;
    createApplicantPortalApp(root, {
      initialUrl: new URL("https://registry.example/applicant/?apiBase=https://outside.example"),
      storage, fetchImpl: fetchImpl as typeof fetch,
    });
    const input = root.querySelector<HTMLInputElement>("[data-api-base-form] [name='apiBase']");
    expect(input?.value).toBe("https://registry.example");
    expect(input?.disabled).toBe(true);
    expect(root.querySelector<HTMLButtonElement>("[data-api-base-form] button[type='submit']")?.disabled).toBe(true);
    await vi.waitFor(() => expect(fetchImpl).toHaveBeenCalled());
    expect(fetchImpl.mock.calls.every(([url]) => String(url).startsWith("https://registry.example/"))).toBe(true);
    expect(storage.setItem).not.toHaveBeenCalled();
  });

  it("exports a historical claim without presenting the API flag as verified trust", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const subjectDid = "did:midnight:testnet:historical-issuer";
    const resourceId = `tr:issuer-resource:v1:${"a".repeat(64)}`;
    const at = "2026-10-15T00:00:00Z";
    let substituteSubject = false;
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/v1/registry/summary") {
        return Response.json({ registryLabel: "local", currentEpochId: "epoch:current" });
      }
      if (path === "/v1/authorizations/evaluate/evidence") {
        return Response.json({
          evaluatedAt: at, statusAtTime: "active", trustedAtTime: true,
          epoch: { epochId: "epoch:issuer" },
          bundle: {
            epoch: { epochId: "epoch:issuer" },
            policy: { policyId: "policy:issuer" },
            authorization: { role: "issuer", subjectDid: substituteSubject ? "did:midnight:testnet:other" : subjectDid, resourceId },
          },
        });
      }
      return Response.json({ entries: [] });
    });
    const storage = { getItem: vi.fn(() => null), setItem: vi.fn() } as unknown as Storage;
    createApplicantPortalApp(root, {
      initialUrl: new URL("https://registry.example/app?apiBase=https%3A%2F%2Fregistry.example"),
      storage, fetchImpl: fetchImpl as typeof fetch,
    });
    await vi.waitFor(() => expect(root.textContent).toContain("Historical authorization evidence"));

    const submit = () => {
      const form = root.querySelector<HTMLFormElement>("[data-historical-authorization]")!;
      form.querySelector<HTMLSelectElement>("[name='role']")!.value = "issuer";
      form.querySelector<HTMLInputElement>("[name='subjectDid']")!.value = subjectDid;
      form.querySelector<HTMLInputElement>("[name='resourceId']")!.value = resourceId;
      form.querySelector<HTMLInputElement>("[name='at']")!.value = at;
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    };
    submit();
    await vi.waitFor(() => expect(root.querySelector("[data-historical-result]")).not.toBeNull());
    expect(root.textContent).toContain("Unverified API claim");
    expect(root.textContent).toContain("epoch:issuer");
    const call = fetchImpl.mock.calls.find(([input]) => new URL(String(input)).pathname === "/v1/authorizations/evaluate/evidence");
    expect(call?.[1]).toMatchObject({ method: "POST", cache: "no-store" });
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ role: "issuer", subjectDid, resourceId, at });

    substituteSubject = true;
    root.querySelector<HTMLButtonElement>("[data-historical-authorization] button")!.focus();
    submit();
    await vi.waitFor(() => expect(root.textContent).toContain("does not match the requested record and epoch"));
    expect(root.querySelector('[role="alert"]')?.textContent).toContain("does not match the requested record and epoch");
    expect(document.activeElement).toBe(root.querySelector("[data-historical-authorization] button"));
    expect(root.querySelector("[data-historical-result]")).toBeNull();
  });

  it("exports exact-context recognition evidence without turning recognition into membership", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const recognizedAuthorityDid = "did:web:authority.example";
    const recognizedRegistryId = "registry:external:one";
    const scopeResourceId = "credential-family:degree:v1";
    const at = "2026-10-15T00:00:00Z";
    let substituteContext = false;
    let omitContext = false;
    let malformedContext = false;
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path === "/v1/registry/summary") {
        return Response.json({ registryLabel: "local", currentEpochId: "epoch:current" });
      }
      if (path === "/v1/recognitions/evaluate/evidence") {
        return Response.json({
          evaluatedAt: at, statusAtTime: "active", trustedAtTime: true,
          epoch: { epochId: "epoch:recognition" },
          bundle: {
            epoch: { epochId: "epoch:recognition" },
            policy: { policyId: "policy:recognition" },
            recognition: {
              recognizedAuthorityDid, recognizedRegistryId,
              scope: { resourceType: "recognized-scope", resourceId: scopeResourceId,
                ...(omitContext ? {} : { context: malformedContext ? ["assurance"]
                  : { purpose: substituteContext ? "other" : "assurance" } }) },
            },
          },
        });
      }
      return Response.json({ entries: [] });
    });
    const storage = { getItem: vi.fn(() => null), setItem: vi.fn() } as unknown as Storage;
    createApplicantPortalApp(root, {
      initialUrl: new URL("https://registry.example/app?apiBase=https%3A%2F%2Fregistry.example"),
      storage, fetchImpl: fetchImpl as typeof fetch,
    });
    await vi.waitFor(() => expect(root.textContent).toContain("Historical recognition evidence"));
    const submit = () => {
      const form = root.querySelector<HTMLFormElement>("[data-historical-recognition]")!;
      const set = (name: string, value: string) => { form.querySelector<HTMLInputElement>(`[name='${name}']`)!.value = value; };
      set("recognizedAuthorityDid", recognizedAuthorityDid);
      set("recognizedRegistryId", recognizedRegistryId);
      set("scopeResourceType", "recognized-scope");
      set("scopeResourceId", scopeResourceId);
      set("at", at);
      form.querySelector<HTMLTextAreaElement>("[name='scopeContext']")!.value = '{"purpose":"assurance"}';
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    };
    submit();
    await vi.waitFor(() => expect(root.querySelector("[data-historical-recognition-result]")).not.toBeNull());
    expect(root.textContent).toContain("Unverified API claim");
    expect(root.textContent).toContain("recognition never grants local issuer");
    const call = fetchImpl.mock.calls.find(([input]) => new URL(String(input)).pathname === "/v1/recognitions/evaluate/evidence");
    expect(call?.[1]).toMatchObject({ method: "POST", cache: "no-store" });
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({
      recognizedAuthorityDid, recognizedRegistryId, scopeResourceType: "recognized-scope",
      scopeResourceId, scopeContext: { purpose: "assurance" }, at,
    });

    substituteContext = true;
    root.querySelector<HTMLButtonElement>("[data-historical-recognition] button")!.focus();
    submit();
    await vi.waitFor(() => expect(root.textContent).toContain("does not match the requested scope and epoch"));
    expect(root.querySelector('[role="alert"]')?.textContent).toContain("does not match the requested scope and epoch");
    expect(document.activeElement).toBe(root.querySelector("[data-historical-recognition] button"));
    expect(root.querySelector("[data-historical-recognition-result]")).toBeNull();
    omitContext = true;
    const contextForm = root.querySelector<HTMLFormElement>("[data-historical-recognition]")!;
    contextForm.querySelector<HTMLTextAreaElement>("[name='scopeContext']")!.value = "{}";
    contextForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(fetchImpl.mock.calls.filter(([input]) =>
      new URL(String(input)).pathname === "/v1/recognitions/evaluate/evidence").length).toBe(3));
    await vi.waitFor(() => expect(root.querySelector<HTMLButtonElement>(
      "[data-historical-recognition] button",
    )?.disabled).toBe(false));
    expect(root.querySelector("[data-historical-recognition-result]")).toBeNull();
    omitContext = false;
    malformedContext = true;
    const malformedForm = root.querySelector<HTMLFormElement>("[data-historical-recognition]")!;
    malformedForm.querySelector<HTMLTextAreaElement>("[name='scopeContext']")!.value = '{"0":"assurance"}';
    malformedForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(fetchImpl.mock.calls.filter(([input]) =>
      new URL(String(input)).pathname === "/v1/recognitions/evaluate/evidence").length).toBe(4));
    expect(root.querySelector("[data-historical-recognition-result]")).toBeNull();
    const callsBeforeInvalid = fetchImpl.mock.calls.length;
    const form = root.querySelector<HTMLFormElement>("[data-historical-recognition]")!;
    form.querySelector<HTMLTextAreaElement>("[name='scopeContext']")!.value = "[]";
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    expect(root.textContent).toContain("Recognition scope context must be a JSON object");
    expect(fetchImpl.mock.calls.length).toBe(callsBeforeInvalid);
  });

  it("permits private evidence only on the same secure or loopback origin", () => {
    expect(canUsePrivateEvidenceHost("https://registry.example", new URL("https://registry.example/app"))).toBe(true);
    expect(canUsePrivateEvidenceHost("http://127.0.0.1:4400", new URL("http://127.0.0.1:4400/app"))).toBe(true);
    expect(canUsePrivateEvidenceHost("http://[::1]:4400", new URL("http://[::1]:4400/app"))).toBe(true);
    expect(canUsePrivateEvidenceHost("http://[::1]:4400", new URL("http://127.0.0.1:4400/app"))).toBe(false);
    expect(canUsePrivateEvidenceHost("http://127.0.0.1:4400", new URL("http://127.0.0.1:4175/app"))).toBe(false);
    expect(canUsePrivateEvidenceHost("http://registry.example", new URL("http://registry.example/app"))).toBe(false);
    expect(canUsePrivateEvidenceHost("https://user:secret@registry.example", new URL("https://registry.example/app"))).toBe(false);
  });

  it("escapes dynamic content before rendering it into innerHTML", () => {
    expect(escapeHtml(`<degree>&"'`)).toBe(
      "&lt;degree&gt;&amp;&quot;&#39;",
    );
  });

  it("shows only active auditor grants without offering an unsigned auditor submission", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const requested: string[] = [];
    const counts = () => ({ proposed: 0, authorized: 0, active: 0, suspended: 0, revoked: 0, superseded: 0, archived: 0 });
    const auditorGrant = {
      label: "identity-audit",
      authorization: {
        authorizationId: "auth:auditor:identity-audit:v1",
        role: "auditor", status: "active", resourceType: "request-profile",
        resourceId: "tr:request-resource:v1:auditor-scope", trustLevel: "approved",
        subjectDid: "did:midnight:testnet:auditor",
        proposedAt: "2020-01-01T00:00:00Z", activeFrom: "2020-01-02T00:00:00Z",
      },
    };
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit): Promise<Response> => {
      const url = new URL(String(input));
      requested.push(`${url.pathname}${url.search}`);
      if (url.pathname === "/v1/registry/summary") {
        return Response.json({
          registryLabel: "local", currentEpochId: "epoch:1",
          issuerCounts: counts(), verifierCounts: counts(),
          recognitionCounts: counts(),
        });
      }
      return Response.json({ entries: url.pathname === "/v1/authorizations/auditor" ? [auditorGrant] : [] });
    });
    createApplicantPortalApp(root, {
      initialUrl: new URL("http://127.0.0.1:4175/?apiBase=http://127.0.0.1:4400"),
      demoMode: true,
      storage: window.localStorage,
      fetchImpl: fetchImpl as typeof fetch,
    });

    await vi.waitFor(() => expect(root.textContent).toContain("identity-audit"));
    expect(root.textContent).toContain("Active auditors");
    expect(root.textContent).toContain("did:midnight:testnet:auditor");
    expect(requested).toContain("/v1/authorizations/auditor?status=active");
    expect(root.querySelector("[data-submit-form] input[name='target'][value='auditor']")).toBeNull();
    expect(root.querySelector<HTMLButtonElement>("[data-application-binding-form] button")?.disabled).toBe(true);
    expect(root.querySelector<HTMLButtonElement>("[data-application-registration-form] button")?.disabled).toBe(true);
    expect(root.querySelector<HTMLButtonElement>("[data-auditor-application-form] button")?.disabled).toBe(true);
    const registrationForm = root.querySelector<HTMLFormElement>("[data-application-registration-form]")!;
    registrationForm.querySelector<HTMLTextAreaElement>("[name='signedApplication']")!.value = '{"applicationId":"application:auditor:one"}';
    registrationForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(root.textContent).toContain("authenticated same-origin"));
    expect(requested.some((path) => path === "/v1/pending-applications")).toBe(false);
    const privateForm = root.querySelector<HTMLFormElement>("[data-application-binding-form]")!;
    privateForm.querySelector<HTMLInputElement>("[name='applicationId']")!.value = "application:auditor:one";
    privateForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(root.textContent).toContain("authenticated same-origin"));
    expect(requested.some((path) => path.startsWith("/v1/application-evidence/"))).toBe(false);
    const target = root.querySelector<HTMLFieldSetElement>(".demo-targets")!;
    const injectedOption = document.createElement("input");
    injectedOption.type = "radio";
    injectedOption.name = "target";
    injectedOption.value = "auditor";
    target.append(injectedOption);
    injectedOption.checked = true;
    root.querySelector<HTMLInputElement>("[name='label']")!.value = "forged-auditor";
    root.querySelector<HTMLFormElement>("[data-submit-form]")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    expect(root.textContent).toContain("does not support that application role");
    expect(fetchImpl.mock.calls.every(([, init]) => init?.method !== "POST")).toBe(true);
  });

  it("loads the canonical auditor request and submits a VP without retaining it in the page", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const applicationId = "application:auditor:one";
    const authorizationId = "auth:auditor:one";
    const nonce = `0x${"1".repeat(64)}`;
    const challengeHash = `0x${"2".repeat(64)}`;
    const binding = {
      applicationId, subjectDid: "did:midnight:auditor:one", role: "auditor",
      policyId: "policy:auditor", policyVersion: "v1", scopeCommitment: `0x${"3".repeat(64)}`,
      scope: { role: "auditor", requestProfileId: "audit-profile:one", purpose: "compliance" },
      governedResource: { type: "requestProfile", id: "request:one" },
    };
    const calls: Array<{ path: string; init: RequestInit | undefined }> = [];
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      calls.push({ path, init });
      if (path === "/v1/pending-applications") return Response.json({ binding, authorizationId, status: "pending" });
      if (path.endsWith("/binding")) return Response.json(binding);
      if (path.endsWith("/challenges")) return Response.json({ applicationId, nonce, challengeHash, expiresAt: "2026-10-13T00:05:00Z" });
      if (path.endsWith("/submissions")) return Response.json({
        evidence: { commitment: `0x${"4".repeat(64)}` },
        receipt: { receiptId: `0x${"5".repeat(64)}` },
      });
      if (path === "/v1/registry/summary") return Response.json({ registryLabel: "local", currentEpochId: "epoch:1" });
      return Response.json({ entries: [] });
    });
    const storage = { getItem: vi.fn(() => null), setItem: vi.fn() } as unknown as Storage;
    createApplicantPortalApp(root, {
      initialUrl: new URL("https://registry.example/app?apiBase=https%3A%2F%2Fregistry.example"),
      storage, fetchImpl: fetchImpl as typeof fetch,
    });
    await vi.waitFor(() => expect(root.textContent).toContain("Pending membership evidence"));
    const registrationForm = root.querySelector<HTMLFormElement>("[data-application-registration-form]")!;
    registrationForm.querySelector<HTMLTextAreaElement>("[name='signedApplication']")!.value = JSON.stringify({
      applicationId, authorizationId, scope: binding.scope, governedResource: binding.governedResource,
      intent: { action: "apply", target: "auditor" }, signature: { value: "signed-request-marker" },
    });
    registrationForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(root.textContent).toContain("registered. Present eligibility evidence next"));
    expect(root.innerHTML).not.toContain("signed-request-marker");
    expect(calls.find((call) => call.path === "/v1/pending-applications")?.init?.method).toBe("POST");
    const bindingForm = root.querySelector<HTMLFormElement>("[data-application-binding-form]")!;
    bindingForm.querySelector<HTMLInputElement>("[name='applicationId']")!.value = applicationId;
    bindingForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(root.textContent).toContain("audit-profile:one"));
    expect(root.textContent).toContain("did:midnight:auditor:one");
    root.querySelector<HTMLButtonElement>("[data-application-challenge]")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain(nonce));
    let vpForm = root.querySelector<HTMLFormElement>("[data-application-vp-form]")!;
    vpForm.querySelector<HTMLTextAreaElement>("[name='presentation']")!.value = '{"privateClaim":"still-editing"}';
    root.querySelector<HTMLButtonElement>("[data-refresh]")!.click();
    await vi.waitFor(() => expect(root.querySelector<HTMLTextAreaElement>("[data-application-vp-form] [name='presentation']")?.value)
      .toBe('{"privateClaim":"still-editing"}'));
    vpForm = root.querySelector<HTMLFormElement>("[data-application-vp-form]")!;
    vpForm.querySelector<HTMLTextAreaElement>("[name='presentation']")!.value = '{"privateClaim":"never-render-me"';
    vpForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(root.textContent).toContain("consent before sharing"));
    expect(calls.some((call) => call.path.endsWith("/submissions"))).toBe(false);
    expect(root.querySelector<HTMLTextAreaElement>("[data-application-vp-form] [name='presentation']")?.value)
      .toBe('{"privateClaim":"never-render-me"');
    vpForm = root.querySelector<HTMLFormElement>("[data-application-vp-form]")!;
    vpForm.querySelector<HTMLInputElement>("[data-vp-consent]")!.checked = true;
    vpForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(root.textContent).toContain("Presentation must be valid JSON."));
    expect(root.innerHTML).not.toContain("never-render-me");
    expect(calls.some((call) => call.path.endsWith("/submissions"))).toBe(false);
    root.querySelector<HTMLButtonElement>("[data-application-challenge]")!.click();
    await vi.waitFor(() => expect(root.querySelector("[data-application-vp-form]")).not.toBeNull());
    vpForm = root.querySelector<HTMLFormElement>("[data-application-vp-form]")!;
    vpForm.querySelector<HTMLTextAreaElement>("[name='presentation']")!.value = JSON.stringify({ privateClaim: "never-render-me" });
    expect(vpForm.querySelector<HTMLInputElement>("[data-vp-consent]")!.checked).toBe(false);
    vpForm.querySelector<HTMLInputElement>("[data-vp-consent]")!.checked = true;
    vpForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(root.textContent).toContain("auditor evidence accepted"));
    expect(root.innerHTML).not.toContain("never-render-me");
    expect(storage.setItem).not.toHaveBeenCalled();
    expect(calls.find((call) => call.path.endsWith("/submissions"))?.init?.body).toBe(
      JSON.stringify({ nonce, challengeHash, presentation: { privateClaim: "never-render-me" } }),
    );
    expect(root.querySelector("[data-application-vp-form]")).toBeNull();
  }, 15_000);

  it("submits only an externally signed auditor request matching every scope field", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const applicationId = "application:auditor:scope-one";
    const authorizationId = "auth:auditor:scope-one";
    const scope = {
      version: "tr-scope-v1", role: "auditor", requestProfileId: "audit-profile:one",
      purpose: "compliance", credentialScopeCommitment: `0x${"a".repeat(64)}`,
      allowedAttributes: ["age", "residency"], allowedPredicates: ["over-18"],
      disclosureLevel: "minimal",
    };
    const governedResource = { type: "requestProfile", id: `tr:request-resource:v1:${"b".repeat(64)}` };
    const signed = {
      applicationId, authorizationId, scope, governedResource,
      intent: { action: "apply", target: "auditor" }, signature: { value: "private-signature-marker" },
    };
    const binding = {
      registryId: "registry:one", applicationId, subjectDid: "did:midnight:auditor:one",
      evidenceVerifierDid: "did:midnight:verifier:one", role: "auditor", scope,
      scopeCommitment: `0x${"c".repeat(64)}`, policyId: "policy:one", policyVersion: "v1",
      governedResource,
    };
    let auditorEntry: { authorization: { authorizationId: string; role: string; status: string; activeFrom: string; effectiveUntil?: string } } | null = null;
    const calls: string[] = [];
    const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      calls.push(path);
      if (path === "/v1/pending-applications") return Response.json({ binding, authorizationId, status: "pending" });
      if (path === `/v1/authorizations/auditor/${encodeURIComponent(authorizationId)}`) return auditorEntry === null
        ? Response.json({ status: 404, title: "authorization not found" }, { status: 404 })
        : Response.json(auditorEntry);
      if (path.startsWith("/v1/authorizations/auditor/")) {
        return Response.json({ status: 404, title: "authorization not found" }, { status: 404 });
      }
      if (path === "/v1/registry/summary") return Response.json({ registryLabel: "local", currentEpochId: "epoch:one" });
      return Response.json({ entries: [] });
    });
    createApplicantPortalApp(root, {
      initialUrl: new URL("https://registry.example/app?apiBase=https%3A%2F%2Fregistry.example"),
      storage: { getItem: () => null, setItem: vi.fn() } as unknown as Storage,
      fetchImpl: fetchImpl as typeof fetch,
    });
    const submit = (request: unknown) => {
      const form = root.querySelector<HTMLFormElement>("[data-auditor-application-form]")!;
      const field = (name: string, value: string) => {
        form.querySelector<HTMLInputElement | HTMLTextAreaElement>(`[name='${name}']`)!.value = value;
      };
      field("requestProfileId", scope.requestProfileId);
      field("purpose", scope.purpose);
      field("credentialScopeCommitment", scope.credentialScopeCommitment);
      field("allowedAttributes", "age\nresidency");
      field("allowedPredicates", "over-18");
      field("disclosureLevel", scope.disclosureLevel);
      field("auditorSignedApplication", JSON.stringify(request));
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    };
    for (const invalid of [
      { ...signed, scope: { ...scope, role: "verifier" }, intent: { action: "apply", target: "verifier" } },
      { ...signed, scope: { role: "auditor", requestProfileId: scope.requestProfileId } },
      { ...signed, scope: { ...scope, purpose: "analytics" } },
      { ...signed, scope: { ...scope, credentialScopeCommitment: `0x${"d".repeat(64)}` } },
    ]) {
      submit(invalid);
      await vi.waitFor(() => expect(root.textContent).toContain("does not match the complete request scope"));
      expect(calls).not.toContain("/v1/pending-applications");
    }
    submit(signed);
    await vi.waitFor(() => expect(root.textContent).toContain("Pending auditor application"));
    expect(calls.filter((path) => path === "/v1/pending-applications")).toHaveLength(1);
    expect(root.innerHTML).not.toContain("private-signature-marker");
    expect(root.textContent).toContain(scope.purpose);
    expect(root.querySelector("[data-auditor-status]")?.textContent).toContain("pending. Current trust: not active");
    const checkStatus = async (status: string, currentTrust: string) => {
      root.querySelector<HTMLFormElement>("[data-auditor-status-form]")!.dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true }),
      );
      await vi.waitFor(() => expect(root.querySelector("[data-auditor-status]")?.textContent)
        .toContain(`${status}. Current trust: ${currentTrust}`));
    };
    auditorEntry = { authorization: {
      authorizationId, role: "auditor", status: "active", activeFrom: "2020-01-01T00:00:00Z",
      effectiveUntil: "2020-01-02T00:00:00Z",
    } };
    await checkStatus("active", "not active");
    auditorEntry = { authorization: {
      authorizationId, role: "auditor", status: "active", activeFrom: "2020-01-01T00:00:00Z",
    } };
    await checkStatus("active", "active");
    auditorEntry = { authorization: {
      authorizationId, role: "auditor", status: "archived", activeFrom: "2020-01-01T00:00:00Z",
    } };
    await checkStatus("archived", "not active");
    root.querySelector<HTMLInputElement>("[name='auditorAuthorizationId']")!.value = "auth:auditor:unknown";
    await checkStatus("not recorded", "not active");
  }, 15_000);

  it("recovers a lost acceptance response without repeating the private VP submission", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const applicationId = "application:issuer:recovered";
    const evidenceCommitment = `0x${"4".repeat(64)}`;
    const calls: Array<{ path: string; method: string | undefined }> = [];
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      calls.push({ path, method: init?.method });
      if (path.endsWith("/receipt")) return Response.json({
        evidence: {
          commitment: evidenceCommitment,
          envelope: { applicationId, role: "issuer", subjectDid: "did:midnight:issuer:<script>" },
        },
        receipt: { receiptId: `0x${"5".repeat(64)}`, evidenceCommitment },
      });
      if (path === "/v1/registry/summary") return Response.json({ registryLabel: "local", currentEpochId: "epoch:1" });
      return Response.json({ entries: [] });
    });
    createApplicantPortalApp(root, {
      initialUrl: new URL("https://registry.example/app?apiBase=https%3A%2F%2Fregistry.example"),
      storage: window.localStorage,
      fetchImpl: fetchImpl as typeof fetch,
    });
    await vi.waitFor(() => expect(root.textContent).toContain("Pending membership evidence"));
    const form = root.querySelector<HTMLFormElement>("[data-application-binding-form]")!;
    form.querySelector<HTMLInputElement>("[name='applicationId']")!.value = applicationId;
    root.querySelector<HTMLButtonElement>("[data-application-receipt]")!.click();
    await vi.waitFor(() => expect(root.textContent).toContain("Accepted evidence recovered"));
    expect(root.textContent).toContain("did:midnight:issuer:<script>");
    expect(root.querySelector("[data-accepted-evidence] script")).toBeNull();
    expect(calls.filter((call) => call.path.endsWith("/receipt"))).toEqual([{
      path: "/v1/application-evidence/application%3Aissuer%3Arecovered/receipt", method: "GET",
    }]);
    expect(calls.some((call) => call.path.endsWith("/submissions") || call.path.endsWith("/challenges"))).toBe(false);
  });

  it("registers issuer, verifier, and maintainer requests through the private evidence panel", async () => {
    for (const role of ["issuer", "verifier", "maintainer"] as const) {
      const root = document.createElement("div");
      document.body.replaceChildren(root);
      const applicationId = `application:${role}:one`;
      const authorizationId = `auth:${role}:one`;
      const governedResource = role === "issuer" ? { type: "schema", id: "tr:schema:one" }
        : role === "maintainer" ? { type: "registry", id: "tr:registry:one" }
          : { type: "requestProfile", id: "tr:request-profile:one" };
      const binding = {
        applicationId, subjectDid: "did:midnight:testnet:applicant", role,
        policyId: "policy:one", policyVersion: "v1", scopeCommitment: `0x${"3".repeat(64)}`,
        scope: { role }, governedResource,
      };
      let returnedBinding = binding;
      let returnedAuthorizationId = authorizationId;
      const calls: string[] = [];
      const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
        const path = new URL(String(input)).pathname;
        calls.push(path);
        if (path === "/v1/pending-applications") return Response.json({
          binding: returnedBinding, authorizationId: returnedAuthorizationId, status: "pending",
        });
        if (path.endsWith("/challenges")) return Response.json({
          applicationId, nonce: `0x${"1".repeat(64)}`, challengeHash: `0x${"2".repeat(64)}`,
          expiresAt: "2026-10-13T00:05:00.000Z",
        });
        if (path.endsWith("/submissions")) return Response.json({
          evidence: { commitment: `0x${"4".repeat(64)}`, envelope: { applicationId, role } },
          receipt: { receiptId: `0x${"5".repeat(64)}`, evidenceCommitment: `0x${"4".repeat(64)}` },
        });
        if (path === "/v1/registry/summary") return Response.json({ registryLabel: "local", currentEpochId: "epoch:one" });
        return Response.json({ entries: [] });
      });
      createApplicantPortalApp(root, {
        initialUrl: new URL("https://registry.example/app?apiBase=https%3A%2F%2Fregistry.example"),
        storage: { getItem: () => null, setItem: vi.fn() } as unknown as Storage,
        fetchImpl: fetchImpl as typeof fetch,
      });
      if (role === "issuer") {
        const invalidForm = root.querySelector<HTMLFormElement>("[data-application-registration-form]")!;
        invalidForm.querySelector<HTMLTextAreaElement>("[name='signedApplication']")!.value = JSON.stringify({
          applicationId, scope: { role: "recognition" }, intent: { target: "recognition" },
        });
        invalidForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
        await vi.waitFor(() => expect(root.textContent).toContain("matching membership role"));
        expect(calls).not.toContain("/v1/pending-applications");
        returnedBinding = { ...binding, governedResource: { ...governedResource, id: "tr:wrong-resource" } };
        const substitutedForm = root.querySelector<HTMLFormElement>("[data-application-registration-form]")!;
        substitutedForm.querySelector<HTMLTextAreaElement>("[name='signedApplication']")!.value = JSON.stringify({
          applicationId, authorizationId, scope: binding.scope, governedResource, intent: { target: role },
        });
        substitutedForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
        await vi.waitFor(() => expect(root.textContent).toContain("canonical pending membership application"));
        expect(root.querySelector("[data-application-challenge]")).toBeNull();
        returnedBinding = binding;
        returnedAuthorizationId = `auth:${role}:substituted`;
        substitutedForm.querySelector<HTMLTextAreaElement>("[name='signedApplication']")!.value = JSON.stringify({
          applicationId, authorizationId, scope: binding.scope, governedResource, intent: { target: role },
        });
        substitutedForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
        await vi.waitFor(() => expect(root.textContent).toContain("canonical pending membership application"));
        expect(root.querySelector("[data-application-challenge]")).toBeNull();
        returnedAuthorizationId = authorizationId;
      }
      const registrationForm = root.querySelector<HTMLFormElement>("[data-application-registration-form]")!;
      registrationForm.querySelector<HTMLTextAreaElement>("[name='signedApplication']")!.value = JSON.stringify({
        applicationId, authorizationId, scope: binding.scope, governedResource: binding.governedResource,
        intent: { target: role }, signature: { value: "private-signature" },
      });
      registrationForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
      await vi.waitFor(() => expect(root.textContent).toContain(`Pending ${role} application`));
      expect(root.textContent).toContain(`Requested role: ${role}`);
      expect(root.innerHTML).not.toContain("private-signature");
      root.querySelector<HTMLButtonElement>("[data-application-challenge]")!.click();
      await vi.waitFor(() => expect(root.querySelector("[data-application-vp-form]")).not.toBeNull());
      const form = root.querySelector<HTMLFormElement>("[data-application-vp-form]")!;
      form.querySelector<HTMLTextAreaElement>("[name='presentation']")!.value = '{"privateClaim":"never-render-me"}';
      form.querySelector<HTMLInputElement>("[data-vp-consent]")!.checked = true;
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
      await vi.waitFor(() => expect(root.textContent).toContain(`${role} evidence accepted`));
      expect(root.innerHTML).not.toContain("never-render-me");
      expect(calls).toContain("/v1/pending-applications");
      expect(calls.some((path) => path.endsWith("/submissions"))).toBe(true);
    }
  }, 20_000);

  it("rejects a binding whose role and scope disagree before issuing a challenge", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path.endsWith("/binding")) return Response.json({
        applicationId: "application:auditor:one", role: "verifier", scope: { role: "auditor" },
        governedResource: { type: "requestProfile", id: "request:one" },
      });
      if (path === "/v1/registry/summary") return Response.json({ registryLabel: "local" });
      return Response.json({ entries: [] });
    });
    createApplicantPortalApp(root, {
      initialUrl: new URL("https://registry.example/app?apiBase=https%3A%2F%2Fregistry.example"),
      storage: { getItem: () => null, setItem: vi.fn() } as unknown as Storage,
      fetchImpl: fetchImpl as typeof fetch,
    });
    const form = root.querySelector<HTMLFormElement>("[data-application-binding-form]")!;
    form.querySelector<HTMLInputElement>("[name='applicationId']")!.value = "application:auditor:one";
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(root.textContent).toContain("not a canonical membership request"));
    expect(root.querySelector("[data-application-challenge]")).toBeNull();
    expect(fetchImpl.mock.calls.some(([input]) => String(input).endsWith("/challenges"))).toBe(false);
  });

  it("discards a pending binding response after the API host changes", async () => {
    const root = document.createElement("div");
    document.body.replaceChildren(root);
    let releaseBinding: ((response: Response) => void) | undefined;
    const fetchImpl = vi.fn(async (input: RequestInfo | URL): Promise<Response> => {
      const path = new URL(String(input)).pathname;
      if (path.endsWith("/binding")) {
        return await new Promise<Response>((resolve) => { releaseBinding = resolve; });
      }
      if (path === "/v1/registry/summary") return Response.json({ registryLabel: "local" });
      return Response.json({ entries: [] });
    });
    createApplicantPortalApp(root, {
      initialUrl: new URL("https://registry.example/app?apiBase=https%3A%2F%2Fregistry.example"),
      storage: { getItem: () => null, setItem: vi.fn() } as unknown as Storage,
      fetchImpl: fetchImpl as typeof fetch,
    });
    const form = root.querySelector<HTMLFormElement>("[data-application-binding-form]")!;
    form.querySelector<HTMLInputElement>("[name='applicationId']")!.value = "application:auditor:one";
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await vi.waitFor(() => expect(releaseBinding).toBeDefined());
    const baseForm = root.querySelector<HTMLFormElement>("[data-api-base-form]")!;
    baseForm.querySelector<HTMLInputElement>("[name='apiBase']")!.value = "https://new-registry.example";
    baseForm.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    releaseBinding!(Response.json({
      applicationId: "application:auditor:one", role: "auditor", scope: { role: "auditor" },
      governedResource: { type: "requestProfile", id: "old-resource" },
    }));
    await vi.waitFor(() => expect(root.textContent).toContain("Private evidence is disabled"));
    expect(root.textContent).not.toContain("old-resource");
    expect(root.querySelector("[data-application-challenge]")).toBeNull();
  });
});
