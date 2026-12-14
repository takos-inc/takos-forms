/**
 * Transactional SQLite repository layer for Takos Forms.
 * Powered by `@takos-inc/edge-kit/sqlite` (dual Edge SQLiteDatabase/1.0.0 + Cloudflare D1).
 */

import {
  createEdgeSqliteClient,
  type AnySqliteBinding,
  type EdgeSqlValue,
} from "@takos-inc/edge-kit/sqlite";
import {
  hasLoneSurrogate,
  normalizeSlug,
  truncateCodePoints,
  truncateUtf8Bytes,
  VALID_FORM_STATUSES,
  validateFormFields,
  type FormField,
  type FormStatus,
} from "../shared/schema";
import { validateWebhookUrl } from "./ssrf";

export class ConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConflictError";
  }
}

export class ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ValidationError";
  }
}

export interface FormRecord {
  id: string;
  slug: string;
  title: string;
  description: string;
  fields: FormField[];
  status: FormStatus;
  submit_label: string;
  success_message: string;
  webhook_url: string | null;
  rate_limit_per_hour: number;
  submission_count: number;
  revision: number;
  created_at: string;
  updated_at: string;
}

export interface PublicFormView {
  id: string;
  slug: string;
  title: string;
  description: string;
  fields: FormField[];
  status: FormStatus;
  submit_label: string;
  success_message: string;
}

export interface SubmissionRecord {
  id: string;
  form_id: string;
  form_revision: number;
  schema_fields: FormField[];
  data: Record<string, string | number | boolean | null>;
  webhook_status: "none" | "delivered" | "failed" | "blocked";
  webhook_http_status: number | null;
  created_at: string;
}

interface RawFormRow {
  id: string;
  slug: string;
  title: string;
  description: string;
  fields_json: string;
  status: string;
  submit_label: string;
  success_message: string;
  webhook_url: string | null;
  rate_limit_per_hour: number;
  submission_count: number;
  revision: number;
  created_at: string;
  updated_at: string;
}

interface RawSubmissionRow {
  id: string;
  form_id: string;
  form_revision: number;
  schema_fields_json: string;
  data_json: string;
  webhook_status: string;
  webhook_http_status: number | null;
  created_at: string;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
export const EXPORT_BATCH_SIZE = 25;

function parseFieldsJson(raw: string): FormField[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as FormField[]) : [];
  } catch {
    return [];
  }
}

function parseDataJson(raw: string): Record<string, string | number | boolean | null> {
  try {
    const parsed = JSON.parse(raw);
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, string | number | boolean | null>)
      : {};
  } catch {
    return {};
  }
}

function rowToForm(row: RawFormRow): FormRecord {
  return {
    id: row.id,
    slug: row.slug,
    title: row.title,
    description: row.description ?? "",
    fields: parseFieldsJson(row.fields_json),
    status: (VALID_FORM_STATUSES.includes(row.status as FormStatus)
      ? row.status
      : "draft") as FormStatus,
    submit_label: row.submit_label || "Submit",
    success_message: row.success_message || "Thank you for your submission.",
    webhook_url: row.webhook_url ?? null,
    rate_limit_per_hour: Number(row.rate_limit_per_hour ?? 30),
    submission_count: Number(row.submission_count ?? 0),
    revision: Number(row.revision ?? 1),
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function rowToSubmission(row: RawSubmissionRow): SubmissionRecord {
  return {
    id: row.id,
    form_id: row.form_id,
    form_revision: Number(row.form_revision ?? 1),
    schema_fields: parseFieldsJson(row.schema_fields_json),
    data: parseDataJson(row.data_json),
    webhook_status:
      row.webhook_status === "delivered" ||
      row.webhook_status === "failed" ||
      row.webhook_status === "blocked"
        ? row.webhook_status
        : "none",
    webhook_http_status:
      typeof row.webhook_http_status === "number" ? row.webhook_http_status : null,
    created_at: row.created_at,
  };
}

export function toPublicFormView(form: FormRecord): PublicFormView {
  return {
    id: form.id,
    slug: form.slug,
    title: form.title,
    description: form.description,
    fields: form.fields,
    status: form.status,
    submit_label: form.submit_label,
    success_message: form.success_message,
  };
}

export function clampLimit(raw: unknown, fallback = 25, max = 40): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.max(1, Math.min(max, Math.floor(n)));
}

export function clampOffset(raw: unknown): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(100_000, Math.floor(n));
}

function validateSafeText(raw: string, fieldName: string, maxCodePoints: number): string {
  if (hasLoneSurrogate(raw)) {
    throw new ValidationError(`${fieldName} contains invalid UTF-16 surrogate code units`);
  }
  return truncateCodePoints(raw.trim(), maxCodePoints);
}

function normalizeRateLimit(raw: unknown, fallback = 30): number {
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 1 || raw > 500) {
    throw new ValidationError("rate_limit_per_hour must be an integer between 1 and 500");
  }
  return raw;
}

function normalizeOptionalWebhookUrl(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") {
    throw new ValidationError("webhook_url must be a string or null");
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const checked = validateWebhookUrl(trimmed);
  if (!checked.ok) {
    throw new ValidationError(`Invalid webhook_url: ${checked.reason}`);
  }
  return checked.url;
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function base64UrlEncode(input: string): string {
  const bytes = textEncoder.encode(input);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

function base64UrlDecode(input: string): string | null {
  try {
    const padded = input.replace(/-/gu, "+").replace(/_/gu, "/") + "===".slice((input.length + 3) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return textDecoder.decode(out);
  } catch {
    return null;
  }
}

export function encodeSubmissionCursor(createdAt: string, id: string): string {
  return base64UrlEncode(JSON.stringify([createdAt, id]));
}

export function decodeSubmissionCursor(cursor: string): { createdAt: string; id: string } | null {
  const decoded = base64UrlDecode(cursor.trim());
  if (!decoded) return null;
  try {
    const parsed = JSON.parse(decoded);
    if (
      Array.isArray(parsed) &&
      parsed.length === 2 &&
      typeof parsed[0] === "string" &&
      typeof parsed[1] === "string" &&
      parsed[0].length > 0 &&
      parsed[1].length > 0
    ) {
      return { createdAt: parsed[0], id: parsed[1] };
    }
    return null;
  } catch {
    return null;
  }
}

const FORM_SELECT_COLS = `id, slug, title, description, fields_json, status, submit_label, success_message,
  webhook_url, rate_limit_per_hour, submission_count, revision, created_at, updated_at`;

/**
 * Resolves exact ID first before falling back to slug lookup so namespaces cannot collide.
 */
export async function findFormByIdOrSlug(
  binding: AnySqliteBinding,
  idOrSlug: string,
): Promise<FormRecord | null> {
  const trimmed = idOrSlug.trim();
  if (!trimmed) return null;
  const db = createEdgeSqliteClient(binding);

  const byId = await db.queryFirst<RawFormRow>(
    `SELECT ${FORM_SELECT_COLS} FROM forms WHERE id = ? LIMIT 1`,
    [trimmed],
  );
  if (byId) return rowToForm(byId);

  const normalized = normalizeSlug(trimmed);
  const bySlug = await db.queryFirst<RawFormRow>(
    `SELECT ${FORM_SELECT_COLS} FROM forms WHERE slug = ? LIMIT 1`,
    [normalized || trimmed],
  );
  return bySlug ? rowToForm(bySlug) : null;
}

export async function listForms(
  binding: AnySqliteBinding,
  options: { status?: FormStatus; limit?: number; offset?: number } = {},
): Promise<{ forms: FormRecord[]; total: number; limit: number; offset: number }> {
  const db = createEdgeSqliteClient(binding);
  const limit = clampLimit(options.limit, 50, 90);
  const offset = clampOffset(options.offset);
  const whereParts: string[] = [];
  const params: EdgeSqlValue[] = [];
  if (options.status && VALID_FORM_STATUSES.includes(options.status)) {
    whereParts.push("status = ?");
    params.push(options.status);
  }
  const whereSql = whereParts.length > 0 ? `WHERE ${whereParts.join(" AND ")}` : "";
  const countRow = await db.queryFirst<{ cnt: number }>(
    `SELECT COUNT(*) AS cnt FROM forms ${whereSql}`,
    params,
  );
  const rows = await db.query<RawFormRow>(
    `SELECT ${FORM_SELECT_COLS}
     FROM forms
     ${whereSql}
     ORDER BY updated_at DESC, id ASC
     LIMIT ? OFFSET ?`,
    [...params, limit, offset],
  );
  return {
    forms: rows.map(rowToForm),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

export interface CreateFormInput {
  title: string;
  slug?: string;
  description?: string;
  fields?: unknown;
  status?: FormStatus;
  submit_label?: string;
  success_message?: string;
  webhook_url?: string | null;
  rate_limit_per_hour?: number;
}

export async function createForm(
  binding: AnySqliteBinding,
  input: CreateFormInput,
): Promise<FormRecord> {
  const title = validateSafeText(input.title, "Form title", 200);
  if (!title) throw new ValidationError("Form title is required");

  let slug: string;
  if (input.slug?.trim()) {
    slug = normalizeSlug(input.slug);
    if (!slug) throw new ValidationError("Form slug is invalid");
  } else {
    slug = normalizeSlug(title);
    if (!slug) {
      slug = `form-${(await sha256Hex(title)).slice(0, 8)}`;
    }
  }
  if (UUID_RE.test(slug)) {
    throw new ValidationError("Form slug cannot be UUID-shaped");
  }

  const description = validateSafeText(input.description ?? "", "Form description", 2000);
  let fields: FormField[];
  try {
    fields = input.fields !== undefined ? validateFormFields(input.fields) : [];
  } catch (err) {
    throw new ValidationError(err instanceof Error ? err.message : "Invalid fields");
  }

  const status: FormStatus = input.status ?? "published";
  if (!VALID_FORM_STATUSES.includes(status)) {
    throw new ValidationError(`Invalid status: ${String(status)}`);
  }

  const submitLabel = validateSafeText(input.submit_label || "Submit", "submit_label", 80) || "Submit";
  const successMessage =
    validateSafeText(
      input.success_message || "Thank you for your submission.",
      "success_message",
      500,
    ) || "Thank you for your submission.";
  const webhookUrl = normalizeOptionalWebhookUrl(input.webhook_url);
  const rateLimitPerHour = normalizeRateLimit(input.rate_limit_per_hour, 30);

  const now = new Date().toISOString();
  const id = crypto.randomUUID();
  const db = createEdgeSqliteClient(binding);

  const txResults = await db.transaction([
    {
      sql: `INSERT INTO forms (
              id, slug, title, description, fields_json, status, submit_label, success_message,
              webhook_url, rate_limit_per_hour, submission_count, revision, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?, ?)
            ON CONFLICT(slug) DO NOTHING
            RETURNING id`,
      params: [
        id,
        slug,
        title,
        description,
        JSON.stringify(fields),
        status,
        submitLabel,
        successMessage,
        webhookUrl,
        rateLimitPerHour,
        now,
        now,
      ],
    },
  ]);

  if ((txResults[0]?.rows.length ?? 0) === 0) {
    throw new ConflictError(`A form with slug "${slug}" already exists`);
  }

  return (await findFormByIdOrSlug(binding, id))!;
}

export interface UpdateFormInput {
  title?: string;
  slug?: string;
  description?: string;
  fields?: unknown;
  status?: FormStatus;
  submit_label?: string;
  success_message?: string;
  webhook_url?: string | null;
  rate_limit_per_hour?: number;
  expected_revision?: number;
}

export async function updateForm(
  binding: AnySqliteBinding,
  idOrSlug: string,
  input: UpdateFormInput,
): Promise<FormRecord | null> {
  const existing = await findFormByIdOrSlug(binding, idOrSlug);
  if (!existing) return null;

  if (
    input.expected_revision !== undefined &&
    input.expected_revision !== existing.revision
  ) {
    throw new ConflictError("Form was modified concurrently; please reload and retry");
  }

  const title =
    input.title !== undefined ? validateSafeText(input.title, "Form title", 200) : existing.title;
  if (!title) throw new ValidationError("Form title cannot be empty");

  const slug = input.slug !== undefined ? normalizeSlug(input.slug) : existing.slug;
  if (!slug) throw new ValidationError("Form slug cannot be empty");
  if (input.slug !== undefined && UUID_RE.test(slug)) {
    throw new ValidationError("Form slug cannot be UUID-shaped");
  }

  const description =
    input.description !== undefined
      ? validateSafeText(input.description, "Form description", 2000)
      : existing.description;

  let fields = existing.fields;
  if (input.fields !== undefined) {
    try {
      fields = validateFormFields(input.fields);
    } catch (err) {
      throw new ValidationError(err instanceof Error ? err.message : "Invalid fields");
    }
  }

  const status = input.status ?? existing.status;
  if (!VALID_FORM_STATUSES.includes(status)) {
    throw new ValidationError(`Invalid status: ${String(status)}`);
  }

  const submitLabel =
    input.submit_label !== undefined
      ? validateSafeText(input.submit_label, "submit_label", 80) || "Submit"
      : existing.submit_label;
  const successMessage =
    input.success_message !== undefined
      ? validateSafeText(input.success_message, "success_message", 500) ||
        "Thank you for your submission."
      : existing.success_message;
  const webhookUrl =
    input.webhook_url !== undefined
      ? normalizeOptionalWebhookUrl(input.webhook_url)
      : existing.webhook_url;
  const rateLimitPerHour =
    input.rate_limit_per_hour !== undefined
      ? normalizeRateLimit(input.rate_limit_per_hour, existing.rate_limit_per_hour)
      : existing.rate_limit_per_hour;

  const db = createEdgeSqliteClient(binding);

  if (slug !== existing.slug) {
    const taken = await db.queryFirst<{ id: string }>(
      "SELECT id FROM forms WHERE slug = ? AND id != ? LIMIT 1",
      [slug, existing.id],
    );
    if (taken) {
      throw new ConflictError(`A form with slug "${slug}" already exists`);
    }
  }

  // Narrow SET clause updating ONLY explicitly provided fields + revision bump
  const setParts: string[] = [];
  const setParams: EdgeSqlValue[] = [];
  if (input.slug !== undefined) {
    setParts.push("slug = ?");
    setParams.push(slug);
  }
  if (input.title !== undefined) {
    setParts.push("title = ?");
    setParams.push(title);
  }
  if (input.description !== undefined) {
    setParts.push("description = ?");
    setParams.push(description);
  }
  if (input.fields !== undefined) {
    setParts.push("fields_json = ?");
    setParams.push(JSON.stringify(fields));
  }
  if (input.status !== undefined) {
    setParts.push("status = ?");
    setParams.push(status);
  }
  if (input.submit_label !== undefined) {
    setParts.push("submit_label = ?");
    setParams.push(submitLabel);
  }
  if (input.success_message !== undefined) {
    setParts.push("success_message = ?");
    setParams.push(successMessage);
  }
  if (input.webhook_url !== undefined) {
    setParts.push("webhook_url = ?");
    setParams.push(webhookUrl);
  }
  if (input.rate_limit_per_hour !== undefined) {
    setParts.push("rate_limit_per_hour = ?");
    setParams.push(rateLimitPerHour);
  }

  const now = new Date().toISOString();
  setParts.push("revision = revision + 1", "updated_at = ?");
  setParams.push(now);

  try {
    const res = await db.execute(
      `UPDATE forms
       SET ${setParts.join(", ")}
       WHERE id = ? AND revision = ?`,
      [...setParams, existing.id, existing.revision],
    );
    if (res.rowsWritten === 0) {
      const stillThere = await findFormByIdOrSlug(binding, existing.id);
      if (!stillThere) return null;
      throw new ConflictError("Form was modified concurrently; please reload and retry");
    }
  } catch (err) {
    if (err instanceof ConflictError) throw err;
    if (slug !== existing.slug) {
      const taken = await db.queryFirst<{ id: string }>(
        "SELECT id FROM forms WHERE slug = ? AND id != ? LIMIT 1",
        [slug, existing.id],
      );
      if (taken) {
        throw new ConflictError(`A form with slug "${slug}" already exists`);
      }
    }
    throw err;
  }

  return (await findFormByIdOrSlug(binding, existing.id))!;
}

export async function deleteForm(
  binding: AnySqliteBinding,
  idOrSlug: string,
): Promise<FormRecord | null> {
  const existing = await findFormByIdOrSlug(binding, idOrSlug);
  if (!existing) return null;
  const db = createEdgeSqliteClient(binding);
  await db.transaction([
    { sql: "DELETE FROM submissions WHERE form_id = ?", params: [existing.id] },
    { sql: "DELETE FROM forms WHERE id = ?", params: [existing.id] },
  ]);
  return existing;
}

/**
 * Atomically checks and increments a fixed-hour per-(form, client IP hash) rate limit bucket.
 */
export async function checkAndConsumeRateLimit(
  binding: AnySqliteBinding,
  formId: string,
  rawClientIp: string,
  limitPerHour: number,
  nowMs = Date.now(),
): Promise<{ allowed: boolean; count: number; retryAfterSeconds: number; ipHash: string }> {
  const db = createEdgeSqliteClient(binding);
  const nowSec = Math.floor(nowMs / 1000);
  const windowStart = Math.floor(nowSec / 3600) * 3600;
  const retryAfterSeconds = Math.max(1, windowStart + 3600 - nowSec);

  const ipHash = await sha256Hex(`takos-forms-ip:${rawClientIp.trim() || "unknown"}`);
  const bucketKey = await sha256Hex(`${formId}:${ipHash}:${windowStart}`);

  const results = await db.transaction([
    {
      sql: "DELETE FROM rate_limits WHERE window_start < ?",
      params: [windowStart - 7200],
    },
    {
      sql: `INSERT INTO rate_limits (bucket_key, window_start, count, updated_at)
            VALUES (?, ?, 1, ?)
            ON CONFLICT(bucket_key) DO UPDATE SET count = count + 1, updated_at = excluded.updated_at
            RETURNING count`,
      params: [bucketKey, windowStart, nowSec],
    },
  ]);

  const count = Number((results[1]?.rows[0] as { count?: number } | undefined)?.count ?? 1);
  return {
    allowed: count <= limitPerHour,
    count,
    retryAfterSeconds,
    ipHash,
  };
}

export async function createSubmission(
  binding: AnySqliteBinding,
  input: {
    form_id: string;
    form_revision: number;
    schema_fields: readonly FormField[];
    data: Record<string, string | number | boolean | null>;
    search_text: string;
    client_ip_hash: string;
    user_agent: string;
  },
): Promise<SubmissionRecord> {
  const db = createEdgeSqliteClient(binding);
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const safeUa = truncateCodePoints(
    hasLoneSurrogate(input.user_agent) ? "" : input.user_agent,
    256,
  );
  const schemaSnapshot = [...input.schema_fields];

  await db.transaction([
    {
      sql: `INSERT INTO submissions (
              id, form_id, form_revision, schema_fields_json, data_json,
              search_text, client_ip_hash, user_agent, webhook_status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'none', ?)`,
      params: [
        id,
        input.form_id,
        input.form_revision,
        JSON.stringify(schemaSnapshot),
        JSON.stringify(input.data),
        input.search_text,
        input.client_ip_hash,
        safeUa,
        now,
      ],
    },
    {
      sql: "UPDATE forms SET submission_count = (SELECT COUNT(*) FROM submissions WHERE form_id = ?) WHERE id = ?",
      params: [input.form_id, input.form_id],
    },
  ]);

  return {
    id,
    form_id: input.form_id,
    form_revision: input.form_revision,
    schema_fields: schemaSnapshot,
    data: input.data,
    webhook_status: "none",
    webhook_http_status: null,
    created_at: now,
  };
}

export async function updateSubmissionWebhookStatus(
  binding: AnySqliteBinding,
  submissionId: string,
  status: "delivered" | "failed" | "blocked",
  httpStatus: number | null,
): Promise<void> {
  const db = createEdgeSqliteClient(binding);
  await db.execute(
    "UPDATE submissions SET webhook_status = ?, webhook_http_status = ? WHERE id = ?",
    [status, httpStatus, submissionId],
  );
}

/**
 * Lists submissions using `instr(search_text, ?) > 0` (compatible with Cloudflare D1's
 * 50-byte LIKE limit) and bounded pages (<= 40 rows to guarantee <= 8 MiB result envelope).
 */
export async function listSubmissions(
  binding: AnySqliteBinding,
  formId: string,
  options: { query?: string; limit?: number; offset?: number } = {},
): Promise<{ submissions: SubmissionRecord[]; total: number; limit: number; offset: number }> {
  const db = createEdgeSqliteClient(binding);
  const limit = clampLimit(options.limit, 25, 40);
  const offset = clampOffset(options.offset);

  const whereParts: string[] = ["form_id = ?"];
  const params: EdgeSqlValue[] = [formId];

  const rawQuery = options.query?.trim() ?? "";
  if (rawQuery && !hasLoneSurrogate(rawQuery)) {
    const normalized = truncateUtf8Bytes(rawQuery.normalize("NFKC").toLowerCase(), 128);
    if (normalized) {
      whereParts.push("instr(search_text, ?) > 0");
      params.push(normalized);
    }
  }

  const whereSql = `WHERE ${whereParts.join(" AND ")}`;
  const countRow = await db.queryFirst<{ cnt: number }>(
    `SELECT COUNT(*) AS cnt FROM submissions ${whereSql}`,
    params,
  );
  const rows = await db.query<RawSubmissionRow>(
    `SELECT id, form_id, form_revision, schema_fields_json, data_json,
            webhook_status, webhook_http_status, created_at
     FROM submissions
     ${whereSql}
     ORDER BY created_at DESC, id DESC
     LIMIT ? OFFSET ?`,
    [...params, limit, offset],
  );

  return {
    submissions: rows.map(rowToSubmission),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

export async function countFormSubmissions(
  binding: AnySqliteBinding,
  formId: string,
): Promise<number> {
  const db = createEdgeSqliteClient(binding);
  const row = await db.queryFirst<{ cnt: number }>(
    "SELECT COUNT(*) AS cnt FROM submissions WHERE form_id = ?",
    [formId],
  );
  return Number(row?.cnt ?? 0);
}

export async function getDistinctSubmissionSchemas(
  binding: AnySqliteBinding,
  formId: string,
): Promise<FormField[][]> {
  const db = createEdgeSqliteClient(binding);
  const rows = await db.query<{ schema_fields_json: string }>(
    "SELECT DISTINCT schema_fields_json FROM submissions WHERE form_id = ? LIMIT 100",
    [formId],
  );
  return rows.map((r) => parseFieldsJson(r.schema_fields_json)).filter((arr) => arr.length > 0);
}

/**
 * Deterministic keyset-paginated batch reader (<= 25 rows/query) keeping every SQLite
 * result envelope safely below 8 MiB even for maximum-size submissions.
 */
export async function fetchSubmissionsExportBatch(
  binding: AnySqliteBinding,
  formId: string,
  options: { afterCreatedAt?: string; afterId?: string; limit?: number } = {},
): Promise<SubmissionRecord[]> {
  const db = createEdgeSqliteClient(binding);
  const batchLimit = Math.max(1, Math.min(options.limit ?? EXPORT_BATCH_SIZE, EXPORT_BATCH_SIZE));

  if (options.afterCreatedAt && options.afterId) {
    const rows = await db.query<RawSubmissionRow>(
      `SELECT id, form_id, form_revision, schema_fields_json, data_json,
              webhook_status, webhook_http_status, created_at
       FROM submissions
       WHERE form_id = ?
         AND (created_at < ? OR (created_at = ? AND id < ?))
       ORDER BY created_at DESC, id DESC
       LIMIT ?`,
      [formId, options.afterCreatedAt, options.afterCreatedAt, options.afterId, batchLimit],
    );
    return rows.map(rowToSubmission);
  }

  const rows = await db.query<RawSubmissionRow>(
    `SELECT id, form_id, form_revision, schema_fields_json, data_json,
            webhook_status, webhook_http_status, created_at
     FROM submissions
     WHERE form_id = ?
     ORDER BY created_at DESC, id DESC
     LIMIT ?`,
    [formId, batchLimit],
  );
  return rows.map(rowToSubmission);
}

/**
 * Bounded, keyset-continuable export helper for MCP `export_submissions`.
 */
export async function listSubmissionsForMcpExport(
  binding: AnySqliteBinding,
  formId: string,
  options: { cursor?: string; limit?: number; maxBytes?: number } = {},
): Promise<{
  submissions: SubmissionRecord[];
  total: number;
  exported_count: number;
  has_more: boolean;
  next_cursor: string | null;
}> {
  const total = await countFormSubmissions(binding, formId);
  const maxItems = Math.max(1, Math.min(Math.floor(options.limit ?? 100), 200));
  const maxBytes = Math.max(8 * 1024, Math.min(options.maxBytes ?? 512 * 1024, 2 * 1024 * 1024));

  let afterCreatedAt: string | undefined;
  let afterId: string | undefined;
  if (options.cursor) {
    const parsed = decodeSubmissionCursor(options.cursor);
    if (!parsed) throw new ValidationError("Invalid pagination cursor");
    afterCreatedAt = parsed.createdAt;
    afterId = parsed.id;
  }

  const collected: SubmissionRecord[] = [];
  let approxBytes = 0;
  let hasMore = false;

  while (collected.length < maxItems) {
    const remaining = maxItems - collected.length;
    const fetchSize = Math.min(EXPORT_BATCH_SIZE, remaining + 1);
    const batch = await fetchSubmissionsExportBatch(binding, formId, {
      afterCreatedAt,
      afterId,
      limit: fetchSize,
    });
    if (batch.length === 0) break;

    let hitCap = false;
    for (let i = 0; i < batch.length; i++) {
      const sub = batch[i]!;
      const subBytes = textEncoder.encode(JSON.stringify(sub.data)).byteLength + 256;
      if (collected.length >= maxItems || (collected.length > 0 && approxBytes + subBytes > maxBytes)) {
        hasMore = true;
        hitCap = true;
        break;
      }
      collected.push(sub);
      approxBytes += subBytes;
      afterCreatedAt = sub.created_at;
      afterId = sub.id;
    }

    if (hitCap) break;
    if (batch.length < fetchSize) break;
  }

  if (!hasMore && collected.length > 0 && afterCreatedAt && afterId) {
    const peek = await fetchSubmissionsExportBatch(binding, formId, {
      afterCreatedAt,
      afterId,
      limit: 1,
    });
    hasMore = peek.length > 0;
  }

  const last = collected[collected.length - 1];
  return {
    submissions: collected,
    total,
    exported_count: collected.length,
    has_more: hasMore,
    next_cursor: hasMore && last ? encodeSubmissionCursor(last.created_at, last.id) : null,
  };
}

/**
 * Atomically deletes a submission and reconciles `forms.submission_count` within ONE transaction
 * using `DELETE ... RETURNING id` so concurrent deletions can never corrupt counts.
 */
export async function deleteSubmission(
  binding: AnySqliteBinding,
  formId: string,
  submissionId: string,
): Promise<boolean> {
  const db = createEdgeSqliteClient(binding);
  const results = await db.transaction([
    {
      sql: "DELETE FROM submissions WHERE id = ? AND form_id = ? RETURNING id",
      params: [submissionId, formId],
    },
    {
      sql: "UPDATE forms SET submission_count = (SELECT COUNT(*) FROM submissions WHERE form_id = ?) WHERE id = ?",
      params: [formId, formId],
    },
  ]);
  return (results[0]?.rows.length ?? 0) > 0;
}
