/**
 * Takos Forms — Pure Web-Standard Edge Worker entrypoint.
 * Powered by `@takos-inc/edge-kit` (SQLite, Auth, Streamable-HTTP MCP 2025-11-25, HTTP security).
 */

import {
  jsonResponse,
  readBoundedBytes,
  readBoundedJson,
  safeDecodePathParam,
  withSecurityHeaders,
} from "@takos-inc/edge-kit/http";
import {
  createMcpHandler,
  MCP_PROTOCOL_VERSION,
  toolError,
  toolJson,
  type McpToolDefinition,
} from "@takos-inc/edge-kit/mcp";
import {
  buildExportColumns,
  exportSubmissionsToCsv,
  renderCsvHeaderLine,
  renderCsvRowLine,
  VALID_FORM_STATUSES,
  validateSubmissionData,
  type FormStatus,
} from "../shared/schema";
import {
  authorizeMcpRequest,
  checkAppAuth,
  handleAuthRoute,
  handleProtectedResourceMetadata,
  verifySameOriginCsrf,
} from "./auth";
import {
  checkAndConsumeRateLimit,
  ConflictError,
  countFormSubmissions,
  createForm,
  createSubmission,
  deleteForm,
  deleteSubmission,
  EXPORT_BATCH_SIZE,
  fetchSubmissionsExportBatch,
  findFormByIdOrSlug,
  getDistinctSubmissionSchemas,
  listForms,
  listSubmissions,
  listSubmissionsForMcpExport,
  toPublicFormView,
  updateForm,
  updateSubmissionWebhookStatus,
  ValidationError,
} from "./db";
import { deliverWebhook } from "./ssrf";
import type { ExecutionContextLike, FormsEnv } from "./types";

const textDecoder = new TextDecoder("utf-8", { fatal: true });
const MAX_PUBLIC_SUBMIT_BYTES = 128 * 1024;

const SPA_SHELL_HTML = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Takos Forms — Form Builder &amp; Submissions</title>
    <link rel="icon" type="image/svg+xml" href="/icon.svg" />
    <link rel="stylesheet" href="/styles.css" />
  </head>
  <body>
    <div id="app" class="app-root"></div>
    <script type="module" src="/app.js"></script>
  </body>
</html>
`;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function extractClientIp(request: Request): string {
  const cfIp = request.headers.get("CF-Connecting-IP")?.trim();
  if (cfIp) return cfIp;
  const xff = request.headers.get("X-Forwarded-For")?.trim();
  if (xff) {
    const first = xff.split(",")[0]?.trim();
    if (first) return first;
  }
  return "unknown";
}

function buildFieldSchemaForMcp() {
  return {
    type: "array" as const,
    maxItems: 50,
    items: {
      type: "object" as const,
      additionalProperties: false,
      required: ["label", "type"],
      properties: {
        id: { type: "string" as const, maxLength: 64 },
        name: { type: "string" as const, maxLength: 64 },
        label: { type: "string" as const, minLength: 1, maxLength: 160 },
        type: {
          type: "string" as const,
          enum: ["text", "textarea", "email", "number", "select", "checkbox"],
        },
        required: { type: "boolean" as const },
        placeholder: { type: "string" as const, maxLength: 200 },
        options: {
          type: "array" as const,
          maxItems: 100,
          items: { type: "string" as const, maxLength: 120 },
        },
        maxLength: { type: "integer" as const, minimum: 1, maximum: 10000 },
        min: { type: "number" as const },
        max: { type: "number" as const },
      },
    },
  };
}

function buildMcpTools(env: FormsEnv): McpToolDefinition[] {
  return [
    {
      name: "list_forms",
      description: "List forms with submission counts and optional status filter.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          status: { type: "string", enum: ["draft", "published", "closed"] },
          limit: { type: "integer", minimum: 1, maximum: 90 },
          offset: { type: "integer", minimum: 0, maximum: 100000 },
        },
      },
      handler: async (args) => {
        const res = await listForms(env.DB, {
          status: typeof args.status === "string" ? (args.status as FormStatus) : undefined,
          limit: typeof args.limit === "number" ? args.limit : undefined,
          offset: typeof args.offset === "number" ? args.offset : undefined,
        });
        return toolJson(res);
      },
    },
    {
      name: "get_form",
      description: "Get a form's full field schema and configuration by ID or slug.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id_or_slug"],
        properties: {
          id_or_slug: { type: "string", minLength: 1, maxLength: 128 },
        },
      },
      handler: async (args) => {
        const form = await findFormByIdOrSlug(env.DB, args.id_or_slug as string);
        if (!form) return toolError(`Form not found: ${String(args.id_or_slug)}`);
        return toolJson({ form, public_path: `/f/${form.slug}` });
      },
    },
    {
      name: "create_form",
      description:
        "Create a new form with typed fields (text, textarea, email, number, select, checkbox) and optional HTTPS webhook URL.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["title"],
        properties: {
          title: { type: "string", minLength: 1, maxLength: 200 },
          slug: { type: "string", maxLength: 64 },
          description: { type: "string", maxLength: 2000 },
          fields: buildFieldSchemaForMcp(),
          status: { type: "string", enum: ["draft", "published", "closed"] },
          submit_label: { type: "string", maxLength: 80 },
          success_message: { type: "string", maxLength: 500 },
          webhook_url: { type: "string", maxLength: 2048 },
          rate_limit_per_hour: { type: "integer", minimum: 1, maximum: 500 },
        },
      },
      handler: async (args) => {
        try {
          const form = await createForm(env.DB, {
            title: args.title as string,
            slug: typeof args.slug === "string" ? args.slug : undefined,
            description: typeof args.description === "string" ? args.description : undefined,
            fields: args.fields,
            status: typeof args.status === "string" ? (args.status as FormStatus) : undefined,
            submit_label: typeof args.submit_label === "string" ? args.submit_label : undefined,
            success_message:
              typeof args.success_message === "string" ? args.success_message : undefined,
            webhook_url: typeof args.webhook_url === "string" ? args.webhook_url : undefined,
            rate_limit_per_hour:
              typeof args.rate_limit_per_hour === "number" ? args.rate_limit_per_hour : undefined,
          });
          return toolJson({ form, public_path: `/f/${form.slug}` });
        } catch (err) {
          return toolError(err instanceof Error ? err.message : "Failed to create form");
        }
      },
    },
    {
      name: "update_form",
      description:
        "Update an existing form's title, fields, status, rate limit, or HTTPS webhook URL with optional optimistic concurrency revision check.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id_or_slug"],
        properties: {
          id_or_slug: { type: "string", minLength: 1, maxLength: 128 },
          title: { type: "string", minLength: 1, maxLength: 200 },
          slug: { type: "string", maxLength: 64 },
          description: { type: "string", maxLength: 2000 },
          fields: buildFieldSchemaForMcp(),
          status: { type: "string", enum: ["draft", "published", "closed"] },
          submit_label: { type: "string", maxLength: 80 },
          success_message: { type: "string", maxLength: 500 },
          webhook_url: {
            type: "string",
            maxLength: 2048,
            description: "HTTPS webhook URL, or empty string to clear.",
          },
          rate_limit_per_hour: { type: "integer", minimum: 1, maximum: 500 },
          expected_revision: {
            type: "integer",
            minimum: 1,
            description: "Optional optimistic concurrency revision check.",
          },
        },
      },
      handler: async (args) => {
        try {
          const form = await updateForm(env.DB, args.id_or_slug as string, {
            title: typeof args.title === "string" ? args.title : undefined,
            slug: typeof args.slug === "string" ? args.slug : undefined,
            description: typeof args.description === "string" ? args.description : undefined,
            fields: args.fields !== undefined ? args.fields : undefined,
            status: typeof args.status === "string" ? (args.status as FormStatus) : undefined,
            submit_label: typeof args.submit_label === "string" ? args.submit_label : undefined,
            success_message:
              typeof args.success_message === "string" ? args.success_message : undefined,
            webhook_url: typeof args.webhook_url === "string" ? args.webhook_url : undefined,
            rate_limit_per_hour:
              typeof args.rate_limit_per_hour === "number" ? args.rate_limit_per_hour : undefined,
            expected_revision:
              typeof args.expected_revision === "number" ? args.expected_revision : undefined,
          });
          if (!form) return toolError(`Form not found: ${String(args.id_or_slug)}`);
          return toolJson({ form });
        } catch (err) {
          return toolError(err instanceof Error ? err.message : "Failed to update form");
        }
      },
    },
    {
      name: "list_submissions",
      description: "Inspect or filter submissions collected for a form by form ID or slug.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["form_id_or_slug"],
        properties: {
          form_id_or_slug: { type: "string", minLength: 1, maxLength: 128 },
          query: { type: "string", maxLength: 128 },
          limit: { type: "integer", minimum: 1, maximum: 40 },
          offset: { type: "integer", minimum: 0, maximum: 100000 },
        },
      },
      handler: async (args) => {
        const form = await findFormByIdOrSlug(env.DB, args.form_id_or_slug as string);
        if (!form) return toolError(`Form not found: ${String(args.form_id_or_slug)}`);
        const res = await listSubmissions(env.DB, form.id, {
          query: typeof args.query === "string" ? args.query : undefined,
          limit: typeof args.limit === "number" ? args.limit : undefined,
          offset: typeof args.offset === "number" ? args.offset : undefined,
        });
        return toolJson({ form_id: form.id, form_slug: form.slug, ...res });
      },
    },
    {
      name: "export_submissions",
      description:
        "Export a form's submissions as formula-safe CSV or lossless structured JSON with cursor pagination.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["form_id_or_slug"],
        properties: {
          form_id_or_slug: { type: "string", minLength: 1, maxLength: 128 },
          format: { type: "string", enum: ["csv", "json"] },
          limit: { type: "integer", minimum: 1, maximum: 200 },
          cursor: {
            type: "string",
            maxLength: 512,
            description: "Opaque continuation cursor returned by a previous export_submissions call.",
          },
        },
      },
      handler: async (args) => {
        const form = await findFormByIdOrSlug(env.DB, args.form_id_or_slug as string);
        if (!form) return toolError(`Form not found: ${String(args.form_id_or_slug)}`);
        const format = args.format === "json" ? "json" : "csv";
        const limit = typeof args.limit === "number" ? args.limit : 100;
        try {
          const result = await listSubmissionsForMcpExport(env.DB, form.id, {
            cursor: typeof args.cursor === "string" ? args.cursor : undefined,
            limit,
          });
          if (format === "json") {
            return toolJson({
              format: "json",
              form: { id: form.id, slug: form.slug, title: form.title, fields: form.fields },
              exported_at: new Date().toISOString(),
              total: result.total,
              exported_count: result.exported_count,
              has_more: result.has_more,
              next_cursor: result.next_cursor,
              submissions: result.submissions,
            });
          }
          const extraSnapshots = await getDistinctSubmissionSchemas(env.DB, form.id);
          const csv = exportSubmissionsToCsv(form.fields, result.submissions, extraSnapshots);
          return toolJson({
            format: "csv",
            form_id: form.id,
            form_slug: form.slug,
            exported_at: new Date().toISOString(),
            total: result.total,
            exported_count: result.exported_count,
            has_more: result.has_more,
            next_cursor: result.next_cursor,
            csv,
          });
        } catch (err) {
          return toolError(err instanceof Error ? err.message : "Failed to export submissions");
        }
      },
    },
  ];
}

async function parsePublicSubmitPayload(
  request: Request,
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; status: 400 | 413; error: string }> {
  const ct = (request.headers.get("Content-Type") ?? "").toLowerCase();
  if (ct.includes("application/x-www-form-urlencoded")) {
    const read = await readBoundedBytes(request, MAX_PUBLIC_SUBMIT_BYTES);
    if (!read.ok) return read;
    let decoded: string;
    try {
      decoded = textDecoder.decode(read.bytes);
    } catch {
      return { ok: false, status: 400, error: "Invalid UTF-8 form body" };
    }
    const params = new URLSearchParams(decoded);
    const out: Record<string, unknown> = {};
    for (const [k, v] of params.entries()) {
      out[k] = v;
    }
    return { ok: true, data: out };
  }

  const parsed = await readBoundedJson(request, MAX_PUBLIC_SUBMIT_BYTES);
  if (!parsed.ok) return parsed;
  if (!isRecord(parsed.data)) {
    return { ok: false, status: 400, error: "Expected JSON object payload" };
  }
  return { ok: true, data: parsed.data };
}

export async function handleFetch(
  request: Request,
  env: FormsEnv,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/healthz" && request.method === "GET") {
    return jsonResponse({
      ok: true,
      service: "takos-forms",
      version: "0.1.0",
      protocolVersion: MCP_PROTOCOL_VERSION,
    });
  }

  // RFC 9728 OAuth Protected Resource Metadata
  const prm = handleProtectedResourceMetadata(request, url, env);
  if (prm) return prm;

  // Streamable-HTTP MCP (2025-11-25)
  if (path === "/mcp") {
    const mcpHandler = createMcpHandler({
      serverInfo: { name: "takos-forms", version: "0.1.0", title: "Takos Forms" },
      instructions:
        "Build forms with typed fields, inspect submissions, and export formula-safe CSV or lossless JSON.",
      tools: buildMcpTools(env),
      canonicalAppUrl: env.APP_URL,
      authorize: async (req) => authorizeMcpRequest(req, env),
    });
    return mcpHandler(request);
  }

  // Public Form API: GET /api/public/forms/:slug
  const pubGetMatch = /^\/api\/public\/forms\/([^/]+)$/u.exec(path);
  if (pubGetMatch && request.method === "GET") {
    const decoded = safeDecodePathParam(pubGetMatch[1]!);
    if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
    const form = await findFormByIdOrSlug(env.DB, decoded.value);
    if (!form || form.status === "draft") {
      return jsonResponse({ error: "Form not found" }, 404);
    }
    return jsonResponse({ form: toPublicFormView(form) });
  }

  // Public Form Submission: POST /api/public/forms/:slug/submit
  const pubSubmitMatch = /^\/api\/public\/forms\/([^/]+)\/submit$/u.exec(path);
  if (pubSubmitMatch && request.method === "POST") {
    const decoded = safeDecodePathParam(pubSubmitMatch[1]!);
    if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
    const form = await findFormByIdOrSlug(env.DB, decoded.value);
    if (!form || form.status === "draft") {
      return jsonResponse({ error: "Form not found" }, 404);
    }
    if (form.status !== "published") {
      return jsonResponse({ error: "This form is no longer accepting submissions" }, 403);
    }

    const parsed = await parsePublicSubmitPayload(request);
    if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);

    // Anti-bot honeypot check: silently accept without storing or triggering webhook
    const honeypotVal = parsed.data._hp_website;
    if (typeof honeypotVal === "string" && honeypotVal.trim().length > 0) {
      return jsonResponse({ ok: true, accepted: true, message: form.success_message }, 202);
    }

    // Per-IP / per-form hourly rate limit
    const rateCheck = await checkAndConsumeRateLimit(
      env.DB,
      form.id,
      extractClientIp(request),
      form.rate_limit_per_hour,
    );
    if (!rateCheck.allowed) {
      return jsonResponse(
        { error: "Rate limit exceeded. Please try again later." },
        429,
        { "Retry-After": String(rateCheck.retryAfterSeconds) },
      );
    }

    const rawAnswers = isRecord(parsed.data.data) ? parsed.data.data : parsed.data;
    const validated = validateSubmissionData(form.fields, rawAnswers);
    if (!validated.ok) {
      return jsonResponse({ error: "Validation failed", fieldErrors: validated.errors }, 400);
    }

    const submission = await createSubmission(env.DB, {
      form_id: form.id,
      form_revision: form.revision,
      schema_fields: form.fields,
      data: validated.data,
      search_text: validated.searchText,
      client_ip_hash: rateCheck.ipHash,
      user_agent: request.headers.get("User-Agent") ?? "",
    });

    // Optional SSRF-safe HTTPS webhook notification
    if (form.webhook_url) {
      const webhookWork = async () => {
        const result = await deliverWebhook(
          form.webhook_url!,
          {
            event: "form.submission",
            form_id: form.id,
            form_slug: form.slug,
            form_title: form.title,
            submission_id: submission.id,
            submitted_at: submission.created_at,
            data: submission.data,
          },
          { fetchFn: env.__WEBHOOK_FETCH__ },
        );
        await updateSubmissionWebhookStatus(env.DB, submission.id, result.status, result.httpStatus);
      };
      if (ctx) {
        ctx.waitUntil(webhookWork());
      } else {
        await webhookWork();
      }
    }

    return jsonResponse(
      {
        ok: true,
        submission_id: submission.id,
        message: form.success_message,
      },
      201,
    );
  }

  // Auth routes
  if (path.startsWith("/api/auth/")) {
    const authRes = await handleAuthRoute(request, url, env);
    if (authRes) return authRes;
    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Owner-protected REST API
  if (path.startsWith("/api/")) {
    const auth = await checkAppAuth(request, env);
    if (!auth.authenticated) {
      return jsonResponse({ error: "Unauthorized", authMode: auth.authMode }, 401);
    }

    const isMutation =
      request.method === "POST" ||
      request.method === "PUT" ||
      request.method === "PATCH" ||
      request.method === "DELETE";
    if (isMutation && auth.viaCookie && !verifySameOriginCsrf(request, env.APP_URL)) {
      return jsonResponse({ error: "Cross-origin mutation rejected" }, 403);
    }

    if (path === "/api/forms" && request.method === "GET") {
      const statusRaw = url.searchParams.get("status")?.trim() as FormStatus | undefined;
      const status = statusRaw && VALID_FORM_STATUSES.includes(statusRaw) ? statusRaw : undefined;
      const limit = url.searchParams.get("limit") ? Number(url.searchParams.get("limit")) : undefined;
      const offset = url.searchParams.get("offset") ? Number(url.searchParams.get("offset")) : undefined;
      return jsonResponse(await listForms(env.DB, { status, limit, offset }));
    }

    if (path === "/api/forms" && request.method === "POST") {
      const parsed = await readBoundedJson(request, 256 * 1024);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
      if (!isRecord(parsed.data)) return jsonResponse({ error: "Expected JSON object" }, 400);
      try {
        const form = await createForm(env.DB, {
          title: typeof parsed.data.title === "string" ? parsed.data.title : "",
          slug: typeof parsed.data.slug === "string" ? parsed.data.slug : undefined,
          description: typeof parsed.data.description === "string" ? parsed.data.description : undefined,
          fields: parsed.data.fields,
          status: typeof parsed.data.status === "string" ? (parsed.data.status as FormStatus) : undefined,
          submit_label:
            typeof parsed.data.submit_label === "string" ? parsed.data.submit_label : undefined,
          success_message:
            typeof parsed.data.success_message === "string" ? parsed.data.success_message : undefined,
          webhook_url:
            typeof parsed.data.webhook_url === "string"
              ? parsed.data.webhook_url
              : parsed.data.webhook_url === null
                ? null
                : undefined,
          rate_limit_per_hour:
            typeof parsed.data.rate_limit_per_hour === "number"
              ? parsed.data.rate_limit_per_hour
              : undefined,
        });
        return jsonResponse({ form }, 201);
      } catch (err) {
        if (err instanceof ConflictError) return jsonResponse({ error: err.message }, 409);
        if (err instanceof ValidationError) return jsonResponse({ error: err.message }, 400);
        return jsonResponse({ error: "Failed to create form" }, 500);
      }
    }

    // Complete streaming export: GET /api/forms/:id/export?format=csv|json
    const exportMatch = /^\/api\/forms\/([^/]+)\/export$/u.exec(path);
    if (exportMatch && request.method === "GET") {
      const decoded = safeDecodePathParam(exportMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
      const form = await findFormByIdOrSlug(env.DB, decoded.value);
      if (!form) return jsonResponse({ error: "Form not found" }, 404);
      const format = url.searchParams.get("format") === "json" ? "json" : "csv";
      const safeName = form.slug.replace(/[^a-zA-Z0-9_-]/gu, "-") || "form";
      const total = await countFormSubmissions(env.DB, form.id);
      const encoder = new TextEncoder();

      if (format === "json") {
        const exportedAt = new Date().toISOString();
        const stream = new ReadableStream<Uint8Array>({
          async start(controller) {
            try {
              const preamble = `{"form":${JSON.stringify({
                id: form.id,
                slug: form.slug,
                title: form.title,
                fields: form.fields,
              })},"exported_at":${JSON.stringify(exportedAt)},"total":${total},"submissions":[`;
              controller.enqueue(encoder.encode(preamble));

              let first = true;
              let afterCreatedAt: string | undefined;
              let afterId: string | undefined;
              while (true) {
                const batch = await fetchSubmissionsExportBatch(env.DB, form.id, {
                  afterCreatedAt,
                  afterId,
                  limit: EXPORT_BATCH_SIZE,
                });
                if (batch.length === 0) break;
                for (const sub of batch) {
                  controller.enqueue(encoder.encode(`${first ? "" : ","}${JSON.stringify(sub)}`));
                  first = false;
                  afterCreatedAt = sub.created_at;
                  afterId = sub.id;
                }
                if (batch.length < EXPORT_BATCH_SIZE) break;
              }
              controller.enqueue(encoder.encode("]}"));
              controller.close();
            } catch (err) {
              controller.error(err);
            }
          },
        });
        return withSecurityHeaders(
          new Response(stream, {
            status: 200,
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              "Content-Disposition": `attachment; filename="${safeName}-submissions.json"`,
              "Cache-Control": "no-store",
              "X-Export-Total": String(total),
            },
          }),
        );
      }

      const historicalSnapshots = await getDistinctSubmissionSchemas(env.DB, form.id);
      const columns = buildExportColumns(form.fields, historicalSnapshots);
      const csvStream = new ReadableStream<Uint8Array>({
        async start(controller) {
          try {
            controller.enqueue(encoder.encode(renderCsvHeaderLine(columns)));
            let afterCreatedAt: string | undefined;
            let afterId: string | undefined;
            while (true) {
              const batch = await fetchSubmissionsExportBatch(env.DB, form.id, {
                afterCreatedAt,
                afterId,
                limit: EXPORT_BATCH_SIZE,
              });
              if (batch.length === 0) break;
              for (const sub of batch) {
                controller.enqueue(encoder.encode(renderCsvRowLine(columns, sub)));
                afterCreatedAt = sub.created_at;
                afterId = sub.id;
              }
              if (batch.length < EXPORT_BATCH_SIZE) break;
            }
            controller.close();
          } catch (err) {
            controller.error(err);
          }
        },
      });
      return withSecurityHeaders(
        new Response(csvStream, {
          status: 200,
          headers: {
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": `attachment; filename="${safeName}-submissions.csv"`,
            "Cache-Control": "no-store",
            "X-Export-Total": String(total),
          },
        }),
      );
    }

    // Delete individual submission: DELETE /api/forms/:id/submissions/:subId
    const subDeleteMatch = /^\/api\/forms\/([^/]+)\/submissions\/([^/]+)$/u.exec(path);
    if (subDeleteMatch && request.method === "DELETE") {
      const formKey = safeDecodePathParam(subDeleteMatch[1]!);
      const subId = safeDecodePathParam(subDeleteMatch[2]!);
      if (!formKey.ok || !subId.ok) return jsonResponse({ error: "Malformed path parameter" }, 400);
      const form = await findFormByIdOrSlug(env.DB, formKey.value);
      if (!form) return jsonResponse({ error: "Form not found" }, 404);
      const deleted = await deleteSubmission(env.DB, form.id, subId.value);
      if (!deleted) return jsonResponse({ error: "Submission not found" }, 404);
      return jsonResponse({ deleted: true, id: subId.value });
    }

    // List submissions: GET /api/forms/:id/submissions
    const subsMatch = /^\/api\/forms\/([^/]+)\/submissions$/u.exec(path);
    if (subsMatch && request.method === "GET") {
      const decoded = safeDecodePathParam(subsMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
      const form = await findFormByIdOrSlug(env.DB, decoded.value);
      if (!form) return jsonResponse({ error: "Form not found" }, 404);
      const q = url.searchParams.get("q")?.trim() || undefined;
      const limit = url.searchParams.get("limit") ? Number(url.searchParams.get("limit")) : undefined;
      const offset = url.searchParams.get("offset") ? Number(url.searchParams.get("offset")) : undefined;
      return jsonResponse(await listSubmissions(env.DB, form.id, { query: q, limit, offset }));
    }

    // Individual form CRUD: /api/forms/:id
    const formMatch = /^\/api\/forms\/([^/]+)$/u.exec(path);
    if (formMatch) {
      const decoded = safeDecodePathParam(formMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);

      if (request.method === "GET") {
        const form = await findFormByIdOrSlug(env.DB, decoded.value);
        if (!form) return jsonResponse({ error: "Form not found" }, 404);
        return jsonResponse({ form });
      }

      if (request.method === "PATCH" || request.method === "PUT") {
        const parsed = await readBoundedJson(request, 256 * 1024);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        if (!isRecord(parsed.data)) return jsonResponse({ error: "Expected JSON object" }, 400);
        try {
          const form = await updateForm(env.DB, decoded.value, {
            title: typeof parsed.data.title === "string" ? parsed.data.title : undefined,
            slug: typeof parsed.data.slug === "string" ? parsed.data.slug : undefined,
            description:
              typeof parsed.data.description === "string" ? parsed.data.description : undefined,
            fields: parsed.data.fields !== undefined ? parsed.data.fields : undefined,
            status:
              typeof parsed.data.status === "string" ? (parsed.data.status as FormStatus) : undefined,
            submit_label:
              typeof parsed.data.submit_label === "string" ? parsed.data.submit_label : undefined,
            success_message:
              typeof parsed.data.success_message === "string"
                ? parsed.data.success_message
                : undefined,
            webhook_url:
              typeof parsed.data.webhook_url === "string"
                ? parsed.data.webhook_url
                : parsed.data.webhook_url === null
                  ? null
                  : undefined,
            rate_limit_per_hour:
              typeof parsed.data.rate_limit_per_hour === "number"
                ? parsed.data.rate_limit_per_hour
                : undefined,
            expected_revision:
              typeof parsed.data.expected_revision === "number"
                ? parsed.data.expected_revision
                : undefined,
          });
          if (!form) return jsonResponse({ error: "Form not found" }, 404);
          return jsonResponse({ form });
        } catch (err) {
          if (err instanceof ConflictError) return jsonResponse({ error: err.message }, 409);
          if (err instanceof ValidationError) return jsonResponse({ error: err.message }, 400);
          return jsonResponse({ error: "Failed to update form" }, 500);
        }
      }

      if (request.method === "DELETE") {
        const deleted = await deleteForm(env.DB, decoded.value);
        if (!deleted) return jsonResponse({ error: "Form not found" }, 404);
        return jsonResponse({ deleted: true, id: deleted.id, slug: deleted.slug });
      }
    }

    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Serve SPA shell for owner dashboard (/) AND public shareable form pages (/f/:slug)
  if (
    (path === "/" || path === "/index.html" || /^\/f\/[^/]+$/u.test(path)) &&
    (request.method === "GET" || request.method === "HEAD")
  ) {
    return withSecurityHeaders(
      new Response(request.method === "HEAD" ? null : SPA_SHELL_HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
        },
      }),
    );
  }

  if (env.ASSETS) {
    const assetRes = await env.ASSETS.fetch(request);
    return withSecurityHeaders(assetRes);
  }

  return withSecurityHeaders(new Response("Not Found", { status: 404 }));
}

export default {
  fetch: handleFetch,
};
