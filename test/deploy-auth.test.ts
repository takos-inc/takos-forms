import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createMockEdgeSqlite } from "@takos-inc/edge-kit/testing";
import { checkAppAuth, getAuthMode } from "../src/worker/auth";
import { createForm, createSubmission } from "../src/worker/db";
import { handleFetch } from "../src/worker/index";
import type { FormsEnv } from "../src/worker/types";

const rootDir = resolve(import.meta.dir, "..");
const schemaSql = readFileSync(resolve(rootDir, "migrations/0001_init.sql"), "utf8");

const cleanups: (() => void)[] = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()?.();
});

function extractHclVariableBlock(hcl: string, varName: string): string {
  const headerRe = new RegExp(`\\bvariable\\s+"${varName}"\\s*\\{`, "gu");
  const matches = [...hcl.matchAll(headerRe)];
  expect(matches.length).toBe(1);
  const match = matches[0]!;
  const openIdx = match.index! + match[0].length - 1;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = openIdx; i < hcl.length; i++) {
    const ch = hcl[i]!;
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) {
        return hcl.slice(openIdx, i + 1);
      }
    }
  }
  throw new Error(`Unclosed variable block for ${varName}`);
}

interface DeployAuthInputs {
  takosumi_accounts_issuer_url?: string;
  takosumi_accounts_client_id?: string;
  takosumi_accounts_client_secret?: string;
  takosumi_accounts_redirect_uri?: string;
  takosumi_accounts_owner_sub?: string;
  app_access_token?: string;
  allow_unauthenticated_access?: boolean;
}

/**
 * Mirrors the exact OpenTofu module auth logic verified against both
 * deploy/takoform-edge-v1/main.tf and deploy/takoform-edge-v2/main.tf.
 */
function evaluateModuleAuth(inputs: DeployAuthInputs, defaultAllowUnauth: boolean) {
  const issuer = (inputs.takosumi_accounts_issuer_url ?? "").trim().replace(/\/+$/u, "");
  const clientId = (inputs.takosumi_accounts_client_id ?? "").trim();
  const clientSecret = (inputs.takosumi_accounts_client_secret ?? "").trim();
  const redirectUri = (inputs.takosumi_accounts_redirect_uri ?? "").trim();
  const ownerSub = (inputs.takosumi_accounts_owner_sub ?? "").trim();
  const accessToken = (inputs.app_access_token ?? "").trim();
  const allowUnauth = inputs.allow_unauthenticated_access ?? defaultAllowUnauth;

  const hasOidc = issuer !== "" && clientId !== "";
  const hasAnyOidcVar =
    issuer !== "" || clientId !== "" || clientSecret !== "" || redirectUri !== "" || ownerSub !== "";
  const hasPartialOidc = hasAnyOidcVar && !hasOidc;
  const hasAppAccessToken = accessToken !== "";
  const effectiveAllowUnauthUi = allowUnauth && !hasAnyOidcVar && !hasAppAccessToken;

  const preconditionPartialOidcOk = !hasPartialOidc;
  const preconditionUiAuthOk = effectiveAllowUnauthUi || hasOidc || hasAppAccessToken;

  const workerVars: Record<string, string> = {};
  if (hasOidc) {
    workerVars.OIDC_ISSUER_URL = issuer;
    workerVars.OIDC_CLIENT_ID = clientId;
    if (redirectUri) workerVars.OIDC_REDIRECT_URI = redirectUri;
    if (ownerSub) workerVars.OIDC_OWNER_SUB = ownerSub;
  }
  if (effectiveAllowUnauthUi) {
    workerVars.ALLOW_UNAUTHENTICATED_ACCESS = "1";
  }

  return {
    ok: preconditionPartialOidcOk && preconditionUiAuthOk,
    preconditionPartialOidcOk,
    preconditionUiAuthOk,
    effectiveAllowUnauthUi,
    workerVars,
  };
}

describe("Takos Forms — OpenTofu deployment modules fail closed by default and reject partial OIDC", () => {
  for (const moduleRelPath of ["deploy/takoform-edge-v1", "deploy/takoform-edge-v2"]) {
    test(`${moduleRelPath} defaults allow_unauthenticated_access to false and guards partial OIDC`, () => {
      const varsHcl = readFileSync(resolve(rootDir, moduleRelPath, "variables.tf"), "utf8");
      const mainHcl = readFileSync(resolve(rootDir, moduleRelPath, "main.tf"), "utf8");

      // allow_unauthenticated_access MUST default to false (matching mcp_allow_unauthenticated)
      const allowUnauthBlock = extractHclVariableBlock(varsHcl, "allow_unauthenticated_access");
      expect(allowUnauthBlock).toMatch(/^\s*default\s*=\s*false\b/mu);
      expect(allowUnauthBlock).not.toMatch(/^\s*default\s*=\s*true\b/mu);

      const mcpAllowUnauthBlock = extractHclVariableBlock(varsHcl, "mcp_allow_unauthenticated");
      expect(mcpAllowUnauthBlock).toMatch(/^\s*default\s*=\s*false\b/mu);

      // Partial OIDC detection must cover all five takosumi_accounts_* variables
      expect(mainHcl).toMatch(
        /has_any_oidc_var\s*=\s*local\.accounts_issuer_url\s*!=\s*""\s*\|\|\s*local\.accounts_client_id\s*!=\s*""\s*\|\|\s*local\.has_client_secret_var\s*\|\|\s*local\.redirect_uri\s*!=\s*""\s*\|\|\s*local\.accounts_owner_sub\s*!=\s*""/u,
      );
      expect(mainHcl).toMatch(/has_partial_oidc\s*=\s*local\.has_any_oidc_var\s*&&\s*!local\.has_oidc/u);

      // effective_allow_unauth_ui must refuse activation whenever ANY OIDC variable or app_access_token is set
      expect(mainHcl).toMatch(
        /effective_allow_unauth_ui\s*=\s*var\.allow_unauthenticated_access\s*&&\s*!local\.has_any_oidc_var\s*&&\s*!local\.has_app_access_token/u,
      );

      // OIDC_ISSUER_URL must only be injected when full OIDC (has_oidc) is configured
      expect(mainHcl).toMatch(/local\.has_oidc\s*\?\s*\{\s*OIDC_ISSUER_URL\s*=\s*local\.accounts_issuer_url\s*\}\s*:\s*\{\}/u);
      expect(mainHcl).not.toMatch(/local\.accounts_issuer_url\s*!=\s*""\s*\?\s*\{\s*OIDC_ISSUER_URL/u);

      // Both preconditions (partial OIDC rejection and UI auth requirement) must be present
      expect(mainHcl).toMatch(/condition\s*=\s*!local\.has_partial_oidc\b/u);
      expect(mainHcl).toMatch(
        /condition\s*=\s*local\.effective_allow_unauth_ui\s*\|\|\s*local\.has_oidc\s*\|\|\s*local\.has_app_access_token\b/u,
      );

      // Default variables fail closed and never emit ALLOW_UNAUTHENTICATED_ACCESS
      const defaultRes = evaluateModuleAuth({}, false);
      expect(defaultRes.ok).toBe(false);
      expect(defaultRes.preconditionUiAuthOk).toBe(false);
      expect(defaultRes.workerVars.ALLOW_UNAUTHENTICATED_ACCESS).toBeUndefined();

      // Every single partial OIDC input must be rejected and never fall back to unauthenticated
      const partialCases: DeployAuthInputs[] = [
        { takosumi_accounts_issuer_url: "https://accounts.example.test" },
        { takosumi_accounts_client_id: "client-123" },
        { takosumi_accounts_client_secret: "secret-value" },
        { takosumi_accounts_redirect_uri: "https://forms.example.test/api/auth/callback" },
        { takosumi_accounts_owner_sub: "owner-sub-123" },
        { takosumi_accounts_issuer_url: "https://accounts.example.test", allow_unauthenticated_access: true },
        { takosumi_accounts_owner_sub: "owner-sub-123", app_access_token: "standalone-token" },
      ];
      for (const tc of partialCases) {
        const res = evaluateModuleAuth(tc, false);
        expect(res.ok).toBe(false);
        expect(res.preconditionPartialOidcOk).toBe(false);
        expect(res.workerVars.ALLOW_UNAUTHENTICATED_ACCESS).toBeUndefined();
        expect(res.workerVars.OIDC_ISSUER_URL).toBeUndefined();
      }

      // Positive controls: full OIDC, standalone app_access_token, and explicit opt-in
      const fullOidc = evaluateModuleAuth(
        {
          takosumi_accounts_issuer_url: "https://accounts.example.test/",
          takosumi_accounts_client_id: "client-123",
          takosumi_accounts_owner_sub: "owner-sub-123",
        },
        false,
      );
      expect(fullOidc.ok).toBe(true);
      expect(fullOidc.workerVars).toEqual({
        OIDC_ISSUER_URL: "https://accounts.example.test",
        OIDC_CLIENT_ID: "client-123",
        OIDC_OWNER_SUB: "owner-sub-123",
      });

      const tokenAuth = evaluateModuleAuth({ app_access_token: "standalone-token" }, false);
      expect(tokenAuth.ok).toBe(true);
      expect(tokenAuth.workerVars).toEqual({});

      const explicitOpen = evaluateModuleAuth({ allow_unauthenticated_access: true }, false);
      expect(explicitOpen.ok).toBe(true);
      expect(explicitOpen.workerVars).toEqual({ ALLOW_UNAUTHENTICATED_ACCESS: "1" });
    });
  }

  test("Worker fails closed on owner /api/* when no ALLOW_UNAUTHENTICATED_ACCESS is injected while preserving public /f/:slug and valid token auth", async () => {
    const mock = await createMockEdgeSqlite({ schemaSql });
    cleanups.push(mock.close);

    // Seed a form with a private webhook URL and a respondent submission
    const seededForm = await createForm(mock.db, {
      title: "Private Intake",
      slug: "private-intake",
      status: "published",
      webhook_url: "https://hooks.acme.org/private-secret-hook",
      fields: [{ id: "fld_email", name: "email", label: "Email", type: "email", required: true }],
    });
    const seededSub = await createSubmission(mock.db, {
      form_id: seededForm.id,
      form_revision: seededForm.revision,
      schema_fields: seededForm.fields,
      data: { email: "respondent@acme.org" },
      search_text: "respondent@acme.org",
      client_ip_hash: "hash-1",
      user_agent: "test-agent",
    });

    // 1. Default fail-closed env (no ALLOW_UNAUTHENTICATED_ACCESS, no OIDC, no APP_ACCESS_TOKEN)
    const lockedEnv: FormsEnv = {
      DB: mock.db,
      APP_URL: "https://forms.example.test",
    };
    expect(getAuthMode(lockedEnv)).toBe("locked");
    expect((await checkAppAuth(new Request("https://forms.example.test/api/forms"), lockedEnv)).authenticated).toBe(
      false,
    );

    const ownerEndpoints: [string, RequestInit?][] = [
      ["/api/forms"],
      ["/api/forms", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ title: "Hijack" }) }],
      [`/api/forms/${seededForm.id}`],
      [`/api/forms/${seededForm.id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ webhook_url: "https://evil.example.org/steal" }) }],
      [`/api/forms/${seededForm.id}/submissions`],
      [`/api/forms/${seededForm.id}/export?format=json`],
      [`/api/forms/${seededForm.id}/export?format=csv`],
      [`/api/forms/${seededForm.id}/submissions/${seededSub.id}`, { method: "DELETE" }],
      [`/api/forms/${seededForm.id}`, { method: "DELETE" }],
    ];
    for (const [path, init] of ownerEndpoints) {
      const res = await handleFetch(new Request(`https://forms.example.test${path}`, init), lockedEnv);
      expect(res.status).toBe(401);
    }

    // Public respondent form remains accessible without exposing webhook_url
    const publicRes = await handleFetch(
      new Request("https://forms.example.test/api/public/forms/private-intake"),
      lockedEnv,
    );
    expect(publicRes.status).toBe(200);
    const publicJson = (await publicRes.json()) as { form: Record<string, unknown> };
    expect(publicJson.form.webhook_url).toBeUndefined();

    // 2. Partial OIDC env without ALLOW_UNAUTHENTICATED_ACCESS stays locked
    const partialOidcEnv: FormsEnv = {
      DB: mock.db,
      APP_URL: "https://forms.example.test",
      OIDC_ISSUER_URL: "https://accounts.example.test",
    };
    expect(getAuthMode(partialOidcEnv)).toBe("locked");
    const partialRes = await handleFetch(new Request("https://forms.example.test/api/forms"), partialOidcEnv);
    expect(partialRes.status).toBe(401);

    // 3. Standalone APP_ACCESS_TOKEN env rejects unauthenticated callers and accepts valid Bearer token
    const tokenEnv: FormsEnv = {
      DB: mock.db,
      APP_URL: "https://forms.example.test",
      APP_ACCESS_TOKEN: "strong-owner-token",
    };
    expect(getAuthMode(tokenEnv)).toBe("token");
    const unauthTokenRes = await handleFetch(new Request("https://forms.example.test/api/forms"), tokenEnv);
    expect(unauthTokenRes.status).toBe(401);

    const authTokenRes = await handleFetch(
      new Request("https://forms.example.test/api/forms", {
        headers: { Authorization: "Bearer strong-owner-token" },
      }),
      tokenEnv,
    );
    expect(authTokenRes.status).toBe(200);

    // 4. Complete OIDC env enters "oidc" mode and rejects unauthenticated callers
    const oidcEnv: FormsEnv = {
      DB: mock.db,
      APP_URL: "https://forms.example.test",
      OIDC_ISSUER_URL: "https://accounts.example.test",
      OIDC_CLIENT_ID: "client-123",
    };
    expect(getAuthMode(oidcEnv)).toBe("oidc");
    const unauthOidcRes = await handleFetch(new Request("https://forms.example.test/api/forms"), oidcEnv);
    expect(unauthOidcRes.status).toBe(401);
  });
});
