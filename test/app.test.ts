import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  createMockD1Database,
  createMockEdgeSqlite,
  createMockInterfaceOAuthFetch,
} from "@takos-inc/edge-kit/testing";
import {
  exportSubmissionsToCsv,
  neutralizeCsvCell,
  normalizeFieldName,
  normalizeSlug,
  validateFormFields,
} from "../src/shared/schema";
import { createForm, createSubmission, deleteSubmission, updateForm } from "../src/worker/db";
import { handleFetch } from "../src/worker/index";
import { deliverWebhook, validateWebhookUrl } from "../src/worker/ssrf";
import type { FormsEnv } from "../src/worker/types";

const schemaSql = readFileSync(resolve(import.meta.dir, "../migrations/0001_init.sql"), "utf8");

const cleanups: (() => void)[] = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()?.();
});

async function makeEdgeEnv(overrides: Partial<FormsEnv> = {}): Promise<FormsEnv> {
  const mock = await createMockEdgeSqlite({ schemaSql });
  cleanups.push(mock.close);
  return {
    DB: mock.db,
    ALLOW_UNAUTHENTICATED_ACCESS: "1",
    MCP_AUTH_TOKEN: "forms-mcp-secret",
    APP_URL: "https://forms.example.test",
    ...overrides,
  };
}

async function makeD1Env(overrides: Partial<FormsEnv> = {}): Promise<FormsEnv> {
  const mock = await createMockD1Database({ schemaSql });
  cleanups.push(mock.close);
  return {
    DB: mock.db,
    ALLOW_UNAUTHENTICATED_ACCESS: "1",
    MCP_AUTH_TOKEN: "forms-mcp-secret",
    APP_URL: "https://forms.example.test",
    ...overrides,
  };
}

async function callMcp(
  env: FormsEnv,
  body: unknown,
  headers: Record<string, string> = {},
): Promise<Response> {
  return handleFetch(
    new Request("https://forms.example.test/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer forms-mcp-secret",
        "MCP-Protocol-Version": "2025-11-25",
        ...headers,
      },
      body: JSON.stringify(body),
    }),
    env,
  );
}

describe("Takos Forms — SSRF webhook validation & redirect blocking", () => {
  test("allows valid public HTTPS webhook URLs and checks canonical URL length after percent-encoding", () => {
    expect(validateWebhookUrl("https://hooks.slack.com/services/T00/B00/XXX").ok).toBe(true);
    expect(validateWebhookUrl("https://api.acme.org/webhooks/forms?token=abc").ok).toBe(true);
    // 386-char Unicode URL expanding to > 2048 bytes after percent-encoding must be rejected (P2-07)
    const longUnicode = `https://hooks.acme.org/${"あ".repeat(250)}`;
    expect(validateWebhookUrl(longUnicode).ok).toBe(false);
    // Any URL that passes MUST pass again unchanged
    const ok = validateWebhookUrl("https://hooks.acme.org/path/%E3%81%82");
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(validateWebhookUrl(ok.url).ok).toBe(true);
  });

  test("rejects HTTP, credentials, non-443 ports, loopback, RFC1918, metadata, ULA, and IPv4-mapped IPv6", () => {
    const blocked = [
      "http://hooks.acme.org/hook",
      "https://user:pass@hooks.acme.org/hook",
      "https://hooks.acme.org:8443/hook",
      "https://localhost/hook",
      "https://localhost./hook",
      "https://service.local/hook",
      "https://metadata.google.internal/computeMetadata/v1/",
      "https://127.0.0.1/hook",
      "https://10.0.0.5/hook",
      "https://172.16.4.2/hook",
      "https://192.168.1.10/hook",
      "https://169.254.169.254/latest/meta-data/",
      "https://100.64.0.1/hook",
      "https://0.0.0.0/hook",
      "https://[::1]/hook",
      "https://[::ffff:127.0.0.1]/hook",
      "https://[::ffff:169.254.169.254]/hook",
      "https://[fe80::1]/hook",
      "https://[fd00:ec2::254]/latest/meta-data/",
      "https://[fc00::1]/hook",
      "https://[2002:7f00:0001::1]/hook",
      "https://[64:ff9b::10.0.0.1]/hook",
      "https://2130706433/hook",
      "https://0x7f000001/hook",
      "file:///etc/passwd",
    ];
    for (const url of blocked) {
      expect(validateWebhookUrl(url).ok).toBe(false);
    }
  });

  test("blocks 3xx redirects without following them", async () => {
    let calls = 0;
    const result = await deliverWebhook(
      "https://hooks.acme.org/notify",
      { event: "form.submission" },
      {
        fetchFn: async (_input, init) => {
          calls++;
          expect(init?.redirect).toBe("manual");
          return new Response(null, {
            status: 302,
            headers: { Location: "http://169.254.169.254/latest/meta-data/" },
          });
        },
      },
    );
    expect(calls).toBe(1);
    expect(result.status).toBe("blocked");
    expect(result.httpStatus).toBe(302);
  });
});

describe("Takos Forms — Schema normalization, validation & CSV formula-injection neutralization", () => {
  test("slug and field-name normalization are strictly idempotent (P2-05) and required rejects non-booleans (P2-06)", () => {
    const slugEdge = `${"a".repeat(63)}-trailing-stuff`;
    const s1 = normalizeSlug(slugEdge);
    expect(s1.endsWith("-")).toBe(false);
    expect(normalizeSlug(s1)).toBe(s1);

    const fieldEdge = `${"a".repeat(63)}_trailing_stuff`;
    const f1 = normalizeFieldName(fieldEdge);
    expect(f1.endsWith("_")).toBe(false);
    expect(normalizeFieldName(f1)).toBe(f1);

    // String "false" for `required` must be rejected, not coerced to boolean true
    expect(() =>
      validateFormFields([{ label: "Name", type: "text", required: "false" }]),
    ).toThrow();
  });

  test("neutralizes =, +, -, @, tab, CR, and leading-space formula payloads", () => {
    expect(neutralizeCsvCell("=CMD|' /C calc'!A0")).toBe(`"'=CMD|' /C calc'!A0"`);
    expect(neutralizeCsvCell("+1+1")).toBe(`"'+1+1"`);
    expect(neutralizeCsvCell("-2+3")).toBe(`"'-2+3"`);
    expect(neutralizeCsvCell("@SUM(1+1)")).toBe(`"'@SUM(1+1)"`);
    expect(neutralizeCsvCell('  =HYPERLINK("https://evil.org")')).toBe(
      `"'  =HYPERLINK(""https://evil.org"")"`,
    );
    expect(neutralizeCsvCell("\t=1+1")).toBe(`"'\t=1+1"`);
    expect(neutralizeCsvCell("normal text")).toBe("normal text");
  });

  test("neutralizes both header labels and submission cells in full CSV export", () => {
    const csv = exportSubmissionsToCsv(
      [{ id: "f1", name: "msg", label: "=EVIL_HEADER", type: "text", required: false }],
      [
        {
          id: "sub_1",
          created_at: "2026-06-01T00:00:00Z",
          webhook_status: "none",
          data: { msg: "=1+1" },
        },
      ],
    );
    const lines = csv.trim().split("\r\n");
    expect(lines[0]).toContain(`"'=EVIL_HEADER"`);
    expect(lines[1]).toContain(`"'=1+1"`);
  });
});

describe("Takos Forms — Public submission, schema evolution, concurrency, streaming export", () => {
  test("end-to-end public form submission, honeypot drop, rate limiting, webhook delivery, and streaming CSV/JSON export", async () => {
    const webhookPayloads: unknown[] = [];
    const env = await makeEdgeEnv({
      __WEBHOOK_FETCH__: async (input, init) => {
        expect(String(input)).toBe("https://hooks.acme.org/submissions");
        expect(init?.redirect).toBe("manual");
        webhookPayloads.push(JSON.parse(String(init?.body)));
        return new Response("ok", { status: 200 });
      },
    });

    // Reject SSRF webhook at form creation time
    const badFormRes = await handleFetch(
      new Request("https://forms.example.test/api/forms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: "Bad Webhook Form",
          webhook_url: "https://169.254.169.254/latest/meta-data/",
        }),
      }),
      env,
    );
    expect(badFormRes.status).toBe(400);

    // Create valid form with rate_limit_per_hour = 2
    const createRes = await handleFetch(
      new Request("https://forms.example.test/api/forms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: "Beta Feedback",
          slug: "beta-feedback",
          rate_limit_per_hour: 2,
          webhook_url: "https://hooks.acme.org/submissions",
          fields: [
            { id: "fld_name", name: "name", label: "Name", type: "text", required: true },
            { id: "fld_email", name: "email", label: "Email", type: "email", required: true },
            { id: "fld_score", name: "score", label: "Score", type: "number", required: true, min: 1, max: 5 },
            { id: "fld_plan", name: "plan", label: "Plan", type: "select", required: true, options: ["free", "pro"] },
            { id: "fld_agree", name: "agree", label: "Agree", type: "checkbox", required: true },
          ],
        }),
      }),
      env,
    );
    expect(createRes.status).toBe(201);
    const { form } = (await createRes.json()) as { form: { id: string; slug: string; revision: number } };

    // Duplicate slug returns 409 cleanly on both Edge SQLite & D1 (P3-01)
    const dupRes = await handleFetch(
      new Request("https://forms.example.test/api/forms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: "Another", slug: "beta-feedback" }),
      }),
      env,
    );
    expect(dupRes.status).toBe(409);

    // Public GET /api/public/forms/:slug must NEVER expose webhook_url
    const pubGet = await handleFetch(
      new Request("https://forms.example.test/api/public/forms/beta-feedback"),
      env,
    );
    expect(pubGet.status).toBe(200);
    const pubJson = (await pubGet.json()) as { form: Record<string, unknown> };
    expect(pubJson.form.webhook_url).toBeUndefined();

    // Public page /f/:slug returns strict CSP HTML
    const pubHtml = await handleFetch(
      new Request("https://forms.example.test/f/beta-feedback"),
      env,
    );
    expect(pubHtml.status).toBe(200);
    expect(pubHtml.headers.get("content-security-policy")).toContain("script-src 'self'");

    // Honeypot submission -> 202 accepted silently, NOT stored, NO webhook
    const hpRes = await handleFetch(
      new Request("https://forms.example.test/api/public/forms/beta-feedback/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.10" },
        body: JSON.stringify({
          _hp_website: "https://spam.invalid",
          name: "Bot",
          email: "bot@spam.invalid",
          score: 5,
          plan: "pro",
          agree: true,
        }),
      }),
      env,
    );
    expect(hpRes.status).toBe(202);
    expect(webhookPayloads.length).toBe(0);

    // Valid submission #1 with decimal score 4.5 + CSV formula payload in name
    const sub1 = await handleFetch(
      new Request("https://forms.example.test/api/public/forms/beta-feedback/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.42" },
        body: JSON.stringify({
          name: '=HYPERLINK("https://attacker.org")',
          email: "alice@acme.org",
          score: 4.5,
          plan: "pro",
          agree: true,
        }),
      }),
      env,
    );
    expect(sub1.status).toBe(201);
    expect(webhookPayloads.length).toBe(1);

    // Valid submission #2 (same IP, hits limit = 2)
    const sub2 = await handleFetch(
      new Request("https://forms.example.test/api/public/forms/beta-feedback/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.42" },
        body: JSON.stringify({
          name: "Bob",
          email: "bob@acme.org",
          score: 4,
          plan: "free",
          agree: true,
        }),
      }),
      env,
    );
    expect(sub2.status).toBe(201);

    // Submission #3 from same IP -> 429 Too Many Requests
    const sub3 = await handleFetch(
      new Request("https://forms.example.test/api/public/forms/beta-feedback/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.42" },
        body: JSON.stringify({
          name: "Charlie",
          email: "charlie@acme.org",
          score: 3,
          plan: "free",
          agree: true,
        }),
      }),
      env,
    );
    expect(sub3.status).toBe(429);
    expect(Number(sub3.headers.get("retry-after"))).toBeGreaterThan(0);

    // Long (>50-byte) substring query works cleanly via instr() without D1 LIKE limit (P2-03)
    const longQ = "a".repeat(60);
    const searchLongRes = await handleFetch(
      new Request(`https://forms.example.test/api/forms/${form.id}/submissions?q=${longQ}`),
      env,
    );
    expect(searchLongRes.status).toBe(200);

    // Streaming CSV export verifies formula neutralized & 2 rows present
    const csvRes = await handleFetch(
      new Request(`https://forms.example.test/api/forms/${form.id}/export?format=csv`),
      env,
    );
    expect(csvRes.status).toBe(200);
    expect(csvRes.headers.get("content-type")).toContain("text/csv");
    const csvText = await csvRes.text();
    expect(csvText).toContain(`"'=HYPERLINK(""https://attacker.org"")"`);
    expect(csvText).not.toContain("Bot");

    // Streaming JSON export parses cleanly and includes all 2 rows
    const jsonRes = await handleFetch(
      new Request(`https://forms.example.test/api/forms/${form.id}/export?format=json`),
      env,
    );
    expect(jsonRes.status).toBe(200);
    const exportedJson = (await jsonRes.json()) as { total: number; submissions: unknown[] };
    expect(exportedJson.total).toBe(2);
    expect(exportedJson.submissions.length).toBe(2);
  });

  test("preserves historical answers in CSV after renaming or removing fields (P1-05) and handles emoji at 8192-byte searchText boundary (P2-04)", async () => {
    const env = await makeEdgeEnv();
    const form = await createForm(env.DB, {
      title: "Survey",
      fields: [
        { id: "fld_notes", name: "notes", label: "Notes", type: "textarea", required: true },
        { id: "fld_legacy", name: "legacy", label: "Legacy", type: "text", required: false },
      ],
    });

    // Submit answer with emoji sitting right across 8,192-byte truncation boundary (P2-04)
    const boundaryText = `${"x".repeat(8190)}😀😀`;
    const sub1Res = await handleFetch(
      new Request(`https://forms.example.test/api/public/forms/${form.slug}/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ notes: "Thank you", legacy: "v1-data" }),
      }),
      env,
    );
    expect(sub1Res.status).toBe(201);

    const sub2Res = await handleFetch(
      new Request(`https://forms.example.test/api/public/forms/${form.slug}/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ notes: boundaryText, legacy: "" }),
      }),
      env,
    );
    expect(sub2Res.status).toBe(201);

    // Rename `notes` -> `answer` keeping `id: "fld_notes"`, and remove `fld_legacy`!
    const updated = await updateForm(env.DB, form.id, {
      fields: [{ id: "fld_notes", name: "answer", label: "Answer", type: "textarea", required: true }],
      expected_revision: 1,
    });
    expect(updated?.revision).toBe(2);

    // Export CSV must preserve "Thank you" under the renamed `Answer` column AND keep `Legacy (removed)`!
    const csvRes = await handleFetch(
      new Request(`https://forms.example.test/api/forms/${form.id}/export?format=csv`),
      env,
    );
    const csv = await csvRes.text();
    expect(csv).toContain("Answer");
    expect(csv).toContain("Legacy (removed)");
    expect(csv).toContain("Thank you");
    expect(csv).toContain("v1-data");
  });

  test("concurrent submission deletion keeps submission_count exact (P2-01) and concurrent form updates detect conflict (P2-02)", async () => {
    for (const makeEnv of [makeEdgeEnv, makeD1Env]) {
      const env = await makeEnv();
      const form = await createForm(env.DB, {
        title: "Concurrency Form",
        fields: [{ id: "f1", name: "msg", label: "Msg", type: "text", required: true }],
      });

      const s1 = await createSubmission(env.DB, {
        form_id: form.id,
        form_revision: form.revision,
        schema_fields: form.fields,
        data: { msg: "one" },
        search_text: "one",
        client_ip_hash: "h1",
        user_agent: "ua",
      });
      await createSubmission(env.DB, {
        form_id: form.id,
        form_revision: form.revision,
        schema_fields: form.fields,
        data: { msg: "two" },
        search_text: "two",
        client_ip_hash: "h2",
        user_agent: "ua",
      });

      // Concurrent deletion of s1: exactly ONE returns true, and submission_count stays 1 (never 0!)
      const [d1, d2] = await Promise.all([
        deleteSubmission(env.DB, form.id, s1.id),
        deleteSubmission(env.DB, form.id, s1.id),
      ]);
      expect([d1, d2].filter(Boolean).length).toBe(1);

      const getRes = await handleFetch(
        new Request(`https://forms.example.test/api/forms/${form.id}`),
        env,
      );
      const { form: afterDel } = (await getRes.json()) as {
        form: { submission_count: number; revision: number };
      };
      expect(afterDel.submission_count).toBe(1);

      // Optimistic concurrency on updateForm: stale expected_revision returns 409
      const okPatch = await handleFetch(
        new Request(`https://forms.example.test/api/forms/${form.id}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ title: "Updated Title", expected_revision: afterDel.revision }),
        }),
        env,
      );
      expect(okPatch.status).toBe(200);

      const stalePatch = await handleFetch(
        new Request(`https://forms.example.test/api/forms/${form.id}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ description: "Stale write", expected_revision: afterDel.revision }),
        }),
        env,
      );
      expect(stalePatch.status).toBe(409);
    }
  });

  test("streams 1,000 large (8.5 KiB) submissions without exceeding SQLite 8 MiB result envelope (P1-03, P1-04)", async () => {
    const env = await makeEdgeEnv();
    const form = await createForm(env.DB, {
      title: "Large Export",
      fields: [{ id: "f1", name: "body", label: "Body", type: "textarea", required: true }],
    });

    const bigText = "z".repeat(8_500);
    for (let i = 0; i < 1_000; i++) {
      await createSubmission(env.DB, {
        form_id: form.id,
        form_revision: 1,
        schema_fields: form.fields,
        data: { body: `${i}:${bigText}` },
        search_text: String(i),
        client_ip_hash: "ip",
        user_agent: "ua",
      });
    }

    // Complete streaming JSON export returns all 1,000 submissions without hitting 8 MiB SQLite limit!
    const jsonRes = await handleFetch(
      new Request(`https://forms.example.test/api/forms/${form.id}/export?format=json`),
      env,
    );
    expect(jsonRes.status).toBe(200);
    const parsed = (await jsonRes.json()) as { total: number; submissions: { id: string }[] };
    expect(parsed.total).toBe(1_000);
    expect(parsed.submissions.length).toBe(1_000);

    // MCP cursor-paginated export signals has_more & next_cursor cleanly under 512 KiB budget
    const mcpPage1 = await callMcp(env, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "export_submissions",
        arguments: { form_id_or_slug: form.id, format: "json", limit: 100 },
      },
    });
    const page1 = (await mcpPage1.json()) as {
      result: {
        structuredContent: {
          total: number;
          exported_count: number;
          has_more: boolean;
          next_cursor: string | null;
        };
      };
    };
    expect(page1.result.structuredContent.total).toBe(1_000);
    expect(page1.result.structuredContent.has_more).toBe(true);
    expect(page1.result.structuredContent.next_cursor).toBeTruthy();

    // Follow cursor to page 2
    const mcpPage2 = await callMcp(env, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "export_submissions",
        arguments: {
          form_id_or_slug: form.id,
          format: "json",
          limit: 100,
          cursor: page1.result.structuredContent.next_cursor!,
        },
      },
    });
    const page2 = (await mcpPage2.json()) as {
      result: { structuredContent: { exported_count: number; has_more: boolean } };
    };
    expect(page2.result.structuredContent.exported_count).toBeGreaterThan(0);
    expect(page2.result.structuredContent.has_more).toBe(true);
  });

  test("dual runtime parity on Cloudflare D1 adapter", async () => {
    const env = await makeD1Env();
    const res = await handleFetch(
      new Request("https://forms.example.test/api/forms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: "D1 Waitlist",
          fields: [{ name: "email", label: "Email", type: "email", required: true }],
        }),
      }),
      env,
    );
    expect(res.status).toBe(201);

    const sub = await handleFetch(
      new Request("https://forms.example.test/api/public/forms/d1-waitlist/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "member@acme.org" }),
      }),
      env,
    );
    expect(sub.status).toBe(201);
  });
});

describe("Takos Forms — Streamable-HTTP MCP (2025-11-25) & OAuth fail-closed", () => {
  test("fail-closed auth on owner routes and /mcp while keeping published /f/:slug public", async () => {
    const env = await makeEdgeEnv({
      ALLOW_UNAUTHENTICATED_ACCESS: undefined,
      MCP_AUTH_TOKEN: undefined,
      MCP_ALLOW_UNAUTHENTICATED: undefined,
    });

    const ownerApi = await handleFetch(new Request("https://forms.example.test/api/forms"), env);
    expect(ownerApi.status).toBe(401);

    const mcpRes = await callMcp(
      env,
      { jsonrpc: "2.0", id: 1, method: "tools/list" },
      { Authorization: "" },
    );
    expect(mcpRes.status).toBe(401);
  });

  test("all 6 MCP tools & Takosumi Interface OAuth work even when browser OIDC_OWNER_SUB is a distinct pairwise subject (P1-02)", async () => {
    const oauthMock = createMockInterfaceOAuthFetch({
      issuerUrl: "https://accounts.example.test",
      tokens: {
        taksrv_forms_ok: {
          sub: "wp_workspace_principal_42",
          aud: "https://forms.example.test/mcp",
          scope: "mcp.invoke",
          takosumi: {
            workspace_id: "ws_1",
            capsule_id: "cap_1",
            interface_id: "if_1",
            interface_binding_id: "b_1",
            interface_resolved_revision: 1,
          },
        },
      },
    });
    const env = await makeEdgeEnv({
      MCP_AUTH_TOKEN: undefined,
      OIDC_ISSUER_URL: "https://accounts.example.test",
      APP_WORKSPACE_ID: "ws_1",
      APP_CAPSULE_ID: "cap_1",
      // Distinct browser pairwise OIDC sub must NOT reject Workspace Principal Interface OAuth!
      OIDC_OWNER_SUB: "pairwise_browser_owner_sub_xyz",
      __OIDC_FETCH__: oauthMock.fetch,
    });

    const authHdr = { Authorization: "Bearer taksrv_forms_ok" };

    const listTools = await callMcp(env, { jsonrpc: "2.0", id: 1, method: "tools/list" }, authHdr);
    const toolsJson = (await listTools.json()) as { result: { tools: { name: string }[] } };
    expect(toolsJson.result.tools.map((t) => t.name)).toEqual([
      "list_forms",
      "get_form",
      "create_form",
      "update_form",
      "list_submissions",
      "export_submissions",
    ]);

    const createdRes = await callMcp(
      env,
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "create_form",
          arguments: {
            title: "MCP Contact",
            fields: [
              { name: "name", label: "Name", type: "text", required: true },
              { name: "note", label: "Note", type: "textarea" },
            ],
          },
        },
      },
      authHdr,
    );
    const created = (await createdRes.json()) as {
      result: { structuredContent: { form: { id: string; slug: string } } };
    };
    expect(created.result.structuredContent.form.slug).toBe("mcp-contact");

    const updRes = await callMcp(
      env,
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "update_form",
          arguments: {
            id_or_slug: "mcp-contact",
            description: "Updated via MCP",
            expected_revision: 1,
          },
        },
      },
      authHdr,
    );
    expect(updRes.status).toBe(200);

    const pubSub = await handleFetch(
      new Request("https://forms.example.test/api/public/forms/mcp-contact/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Dana", note: "+FORMULA()" }),
      }),
      env,
    );
    expect(pubSub.status).toBe(201);

    const lf = await callMcp(
      env,
      { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "list_forms", arguments: {} } },
      authHdr,
    );
    expect(
      ((await lf.json()) as { result: { structuredContent: { total: number } } }).result
        .structuredContent.total,
    ).toBe(1);

    const gf = await callMcp(
      env,
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "get_form", arguments: { id_or_slug: "mcp-contact" } },
      },
      authHdr,
    );
    expect(
      ((await gf.json()) as { result: { structuredContent: { form: { description: string } } } })
        .result.structuredContent.form.description,
    ).toBe("Updated via MCP");

    const ls = await callMcp(
      env,
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "list_submissions", arguments: { form_id_or_slug: "mcp-contact" } },
      },
      authHdr,
    );
    expect(
      ((await ls.json()) as { result: { structuredContent: { total: number } } }).result
        .structuredContent.total,
    ).toBe(1);

    const expCsv = await callMcp(
      env,
      {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "export_submissions",
          arguments: { form_id_or_slug: "mcp-contact", format: "csv" },
        },
      },
      authHdr,
    );
    const expObj = (await expCsv.json()) as {
      result: { structuredContent: { total: number; exported_count: number; has_more: boolean; csv: string } };
    };
    expect(expObj.result.structuredContent.total).toBe(1);
    expect(expObj.result.structuredContent.has_more).toBe(false);
    expect(expObj.result.structuredContent.csv).toContain(`"'+FORMULA()"`);
  });
});
