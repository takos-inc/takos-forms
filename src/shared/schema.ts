/**
 * Form field schema validation, submission validation, schema-evolution-aware export columns,
 * and OWASP-hardened CSV export (with formula-injection neutralization) for Takos Forms.
 * Pure Web Standards — zero node:* or bun:* imports.
 */

export type FormFieldType = "text" | "textarea" | "email" | "number" | "select" | "checkbox";
export type FormStatus = "draft" | "published" | "closed";

export const VALID_FIELD_TYPES: readonly FormFieldType[] = [
  "text",
  "textarea",
  "email",
  "number",
  "select",
  "checkbox",
];
export const VALID_FORM_STATUSES: readonly FormStatus[] = ["draft", "published", "closed"];

export interface FormField {
  readonly id: string;
  readonly name: string;
  readonly label: string;
  readonly type: FormFieldType;
  readonly required: boolean;
  readonly placeholder?: string;
  readonly options?: readonly string[];
  readonly maxLength?: number;
  readonly min?: number;
  readonly max?: number;
}

export interface SubmissionExportRow {
  readonly id: string;
  readonly created_at: string;
  readonly webhook_status: string;
  readonly data: Readonly<Record<string, string | number | boolean | null>>;
  readonly schema_fields?: readonly FormField[];
}

export interface ExportCsvColumn {
  readonly fieldId: string;
  readonly currentName: string | null;
  readonly historicalNames: readonly string[];
  readonly label: string;
}

const FIELD_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/u;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/u;
const MAX_FIELDS_PER_FORM = 50;
const MAX_TEXT_FIELD_LEN = 10_000;
const MAX_OPTIONS_PER_SELECT = 100;
const textEncoder = new TextEncoder();

export function hasLoneSurrogate(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) return true;
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function codePointLength(value: string): number {
  let count = 0;
  for (const _ch of value) count++;
  return count;
}

export function truncateCodePoints(value: string, maxCodePoints: number): string {
  if (maxCodePoints <= 0) return "";
  let out = "";
  let count = 0;
  for (const ch of value) {
    if (count >= maxCodePoints) break;
    out += ch;
    count++;
  }
  return out;
}

export function truncateUtf8Bytes(value: string, maxBytes: number): string {
  if (maxBytes <= 0) return "";
  if (textEncoder.encode(value).byteLength <= maxBytes) return value;
  let out = "";
  let used = 0;
  for (const ch of value) {
    const chBytes = textEncoder.encode(ch).byteLength;
    if (used + chBytes > maxBytes) break;
    out += ch;
    used += chBytes;
  }
  return out;
}

/**
 * Strictly idempotent slug normalization:
 * `normalizeSlug(normalizeSlug(x)) === normalizeSlug(x)` for all inputs.
 */
export function normalizeSlug(raw: string): string {
  return raw
    .normalize("NFKC")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, "-")
    .replace(/^-+|-+$/gu, "")
    .slice(0, 64)
    .replace(/^-+|-+$/gu, "");
}

/**
 * Strictly idempotent field name normalization:
 * `normalizeFieldName(normalizeFieldName(x)) === normalizeFieldName(x)` for all inputs.
 */
export function normalizeFieldName(raw: string): string {
  return raw
    .normalize("NFKC")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, "_")
    .replace(/^_+|_+$/gu, "")
    .replace(/^([0-9])/u, "f_$1")
    .slice(0, 64)
    .replace(/^_+|_+$/gu, "");
}

/**
 * Validates and normalizes an array of typed form fields.
 * Throws Error on invalid field definitions (strict type checking — no silent string-to-bool coercion).
 */
export function validateFormFields(rawFields: unknown): FormField[] {
  if (!Array.isArray(rawFields)) {
    throw new Error("fields must be an array");
  }
  if (rawFields.length > MAX_FIELDS_PER_FORM) {
    throw new Error(`A form can have at most ${MAX_FIELDS_PER_FORM} fields`);
  }

  const seenNames = new Set<string>();
  const seenIds = new Set<string>();
  const fields: FormField[] = [];

  for (let i = 0; i < rawFields.length; i++) {
    const item = rawFields[i];
    if (item === null || typeof item !== "object" || Array.isArray(item)) {
      throw new Error(`fields[${i}] must be an object`);
    }
    const obj = item as Record<string, unknown>;
    const type = obj.type;
    if (typeof type !== "string" || !VALID_FIELD_TYPES.includes(type as FormFieldType)) {
      throw new Error(`fields[${i}].type must be one of: ${VALID_FIELD_TYPES.join(", ")}`);
    }

    if (typeof obj.label !== "string" || hasLoneSurrogate(obj.label)) {
      throw new Error(`fields[${i}].label must be a valid string`);
    }
    const label = truncateCodePoints(obj.label.trim(), 160);
    if (!label) {
      throw new Error(`fields[${i}].label is required`);
    }

    if (obj.name !== undefined && typeof obj.name !== "string") {
      throw new Error(`fields[${i}].name must be a string`);
    }
    const rawName = typeof obj.name === "string" && obj.name.trim() ? obj.name : label;
    const name = normalizeFieldName(rawName);
    if (!name || !FIELD_NAME_RE.test(name)) {
      throw new Error(`fields[${i}].name is invalid (must start with a-z and contain [a-z0-9_])`);
    }
    if (name.startsWith("_hp")) {
      throw new Error(`fields[${i}].name cannot use reserved honeypot prefix "_hp"`);
    }
    if (seenNames.has(name)) {
      throw new Error(`Duplicate field name "${name}"`);
    }
    seenNames.add(name);

    let id: string;
    if (obj.id !== undefined) {
      if (typeof obj.id !== "string" || !/^[A-Za-z0-9_-]{1,64}$/u.test(obj.id.trim())) {
        throw new Error(`fields[${i}].id must match ^[A-Za-z0-9_-]{1,64}$`);
      }
      id = obj.id.trim();
    } else {
      id = `fld_${i + 1}_${name.slice(0, 24)}`;
    }
    if (seenIds.has(id)) {
      throw new Error(`Duplicate field id "${id}"`);
    }
    seenIds.add(id);

    if (obj.required !== undefined && typeof obj.required !== "boolean") {
      throw new Error(`fields[${i}].required must be a boolean`);
    }
    const required = obj.required === true;

    let placeholder: string | undefined;
    if (obj.placeholder !== undefined && obj.placeholder !== null) {
      if (typeof obj.placeholder !== "string" || hasLoneSurrogate(obj.placeholder)) {
        throw new Error(`fields[${i}].placeholder must be a valid string`);
      }
      const trimmedPh = truncateCodePoints(obj.placeholder.trim(), 200);
      if (trimmedPh) placeholder = trimmedPh;
    }

    let options: string[] | undefined;
    if (type === "select") {
      if (!Array.isArray(obj.options)) {
        throw new Error(`Select field "${name}" requires a non-empty options array`);
      }
      const cleanedOpts: string[] = [];
      const seenOpts = new Set<string>();
      for (const rawOpt of obj.options) {
        if (typeof rawOpt !== "string" || hasLoneSurrogate(rawOpt)) {
          throw new Error(`Select field "${name}" options must be valid strings`);
        }
        const opt = truncateCodePoints(rawOpt.trim(), 120);
        if (opt && !seenOpts.has(opt)) {
          seenOpts.add(opt);
          cleanedOpts.push(opt);
        }
      }
      if (cleanedOpts.length === 0 || cleanedOpts.length > MAX_OPTIONS_PER_SELECT) {
        throw new Error(
          `Select field "${name}" must have 1..${MAX_OPTIONS_PER_SELECT} non-empty options`,
        );
      }
      options = cleanedOpts;
    }

    let maxLength: number | undefined;
    if (obj.maxLength !== undefined && obj.maxLength !== null) {
      if (
        typeof obj.maxLength !== "number" ||
        !Number.isInteger(obj.maxLength) ||
        obj.maxLength < 1 ||
        obj.maxLength > MAX_TEXT_FIELD_LEN
      ) {
        throw new Error(`fields[${i}].maxLength must be an integer in 1..${MAX_TEXT_FIELD_LEN}`);
      }
      maxLength = obj.maxLength;
    }

    let min: number | undefined;
    let max: number | undefined;
    if (type === "number") {
      if (obj.min !== undefined && obj.min !== null) {
        if (typeof obj.min !== "number" || !Number.isFinite(obj.min)) {
          throw new Error(`fields[${i}].min must be a finite number`);
        }
        min = obj.min;
      }
      if (obj.max !== undefined && obj.max !== null) {
        if (typeof obj.max !== "number" || !Number.isFinite(obj.max)) {
          throw new Error(`fields[${i}].max must be a finite number`);
        }
        max = obj.max;
      }
      if (min !== undefined && max !== undefined && min > max) {
        throw new Error(`fields[${i}].min cannot exceed max`);
      }
    }

    fields.push({
      id,
      name,
      label,
      type: type as FormFieldType,
      required,
      ...(placeholder ? { placeholder } : {}),
      ...(options ? { options } : {}),
      ...(maxLength !== undefined ? { maxLength } : {}),
      ...(min !== undefined ? { min } : {}),
      ...(max !== undefined ? { max } : {}),
    });
  }

  return fields;
}

/**
 * Validates and coerces a public submission against a form's typed field definitions.
 * Unknown properties are ignored; only declared field names are retained.
 */
export function validateSubmissionData(
  fields: readonly FormField[],
  rawPayload: Record<string, unknown>,
):
  | { ok: true; data: Record<string, string | number | boolean | null>; searchText: string }
  | { ok: false; errors: Record<string, string> } {
  const data: Record<string, string | number | boolean | null> = {};
  const errors: Record<string, string> = {};
  const searchTokens: string[] = [];

  for (const field of fields) {
    const raw = Object.hasOwn(rawPayload, field.name) ? rawPayload[field.name] : undefined;

    if (field.type === "checkbox") {
      const checked =
        raw === true || raw === "true" || raw === "on" || raw === "1" || raw === 1;
      if (field.required && !checked) {
        errors[field.name] = `${field.label} is required`;
      } else {
        data[field.name] = checked;
        searchTokens.push(checked ? "true" : "false");
      }
      continue;
    }

    if (raw === undefined || raw === null || (typeof raw === "string" && raw.trim() === "")) {
      if (field.required) {
        errors[field.name] = `${field.label} is required`;
      } else {
        data[field.name] = null;
      }
      continue;
    }

    if (field.type === "number") {
      const num =
        typeof raw === "number"
          ? raw
          : typeof raw === "string" && raw.trim() !== ""
            ? Number(raw.trim())
            : Number.NaN;
      if (!Number.isFinite(num)) {
        errors[field.name] = `${field.label} must be a valid number`;
        continue;
      }
      if (field.min !== undefined && num < field.min) {
        errors[field.name] = `${field.label} must be >= ${field.min}`;
        continue;
      }
      if (field.max !== undefined && num > field.max) {
        errors[field.name] = `${field.label} must be <= ${field.max}`;
        continue;
      }
      data[field.name] = num;
      searchTokens.push(String(num));
      continue;
    }

    if (typeof raw !== "string") {
      errors[field.name] = `${field.label} must be text`;
      continue;
    }
    if (hasLoneSurrogate(raw)) {
      errors[field.name] = `${field.label} contains invalid Unicode text`;
      continue;
    }

    const value = raw.trim();
    const limit = field.maxLength ?? (field.type === "textarea" ? 10_000 : 1_000);
    if (codePointLength(value) > limit) {
      errors[field.name] = `${field.label} exceeds ${limit} characters`;
      continue;
    }

    if (field.type === "email") {
      if (value.length > 320 || !EMAIL_RE.test(value)) {
        errors[field.name] = `${field.label} must be a valid email address`;
        continue;
      }
    }

    if (field.type === "select") {
      if (!field.options || !field.options.includes(value)) {
        errors[field.name] = `${field.label} must be one of the allowed options`;
        continue;
      }
    }

    data[field.name] = value;
    searchTokens.push(value);
  }

  if (Object.keys(errors).length > 0) {
    return { ok: false, errors };
  }

  const normalizedSearch = searchTokens.join(" ").normalize("NFKC").toLowerCase();
  const searchText = truncateUtf8Bytes(normalizedSearch, 8_192);
  return { ok: true, data, searchText };
}

/**
 * Builds export columns covering ALL current fields AND any renamed/removed historical fields
 * present across submission schema snapshots, matched by stable `field.id`.
 */
export function buildExportColumns(
  currentFields: readonly FormField[],
  historicalSnapshots: readonly (readonly FormField[])[] = [],
): ExportCsvColumn[] {
  const byId = new Map<
    string,
    { fieldId: string; currentName: string | null; historicalNames: Set<string>; label: string }
  >();
  const orderedIds: string[] = [];

  for (const field of currentFields) {
    byId.set(field.id, {
      fieldId: field.id,
      currentName: field.name,
      historicalNames: new Set([field.name]),
      label: field.label || field.name,
    });
    orderedIds.push(field.id);
  }

  for (const snapshot of historicalSnapshots) {
    for (const hist of snapshot) {
      const existing = byId.get(hist.id);
      if (existing) {
        existing.historicalNames.add(hist.name);
      } else {
        byId.set(hist.id, {
          fieldId: hist.id,
          currentName: null,
          historicalNames: new Set([hist.name]),
          label: `${hist.label || hist.name} (removed)`,
        });
        orderedIds.push(hist.id);
      }
    }
  }

  return orderedIds.map((id) => {
    const entry = byId.get(id)!;
    return {
      fieldId: entry.fieldId,
      currentName: entry.currentName,
      historicalNames: Array.from(entry.historicalNames),
      label: entry.label,
    };
  });
}

/**
 * Resolves a submission's answer for a column across field renames by checking:
 * 1. The submission's own schema snapshot for a matching `field.id`
 * 2. The current field name
 * 3. Any historical field name associated with that `field.id`
 */
export function resolveSubmissionCellValue(
  sub: SubmissionExportRow,
  col: ExportCsvColumn,
): string | number | boolean | null {
  if (sub.schema_fields && sub.schema_fields.length > 0) {
    const snapField = sub.schema_fields.find((f) => f.id === col.fieldId);
    if (snapField && Object.hasOwn(sub.data, snapField.name)) {
      return sub.data[snapField.name] ?? null;
    }
  }
  if (col.currentName && Object.hasOwn(sub.data, col.currentName)) {
    return sub.data[col.currentName] ?? null;
  }
  for (const name of col.historicalNames) {
    if (Object.hasOwn(sub.data, name)) {
      return sub.data[name] ?? null;
    }
  }
  return "";
}

/**
 * Neutralizes spreadsheet CSV formula injection (OWASP defense) and applies RFC 4180 quoting.
 * Prefixes any value whose start (or leading whitespace/control prefix) begins with `=`, `+`,
 * `-`, `@`, `\t`, or `\r` with a single apostrophe (`'`) before quoting.
 */
export function neutralizeCsvCell(raw: unknown): string {
  const str =
    raw === null || raw === undefined
      ? ""
      : typeof raw === "string"
        ? raw
        : typeof raw === "boolean" || typeof raw === "number"
          ? String(raw)
          : JSON.stringify(raw);

  const normalized = str.replace(/\r\n/gu, "\n");
  const isFormulaRisk =
    /^[\x00-\x20]*[=+\-@]/u.test(normalized) || /^[\t\r]/u.test(normalized);
  const safe = isFormulaRisk ? `'${normalized}` : normalized;

  if (isFormulaRisk || /[",\r\n]/u.test(safe)) {
    return `"${safe.replace(/"/gu, '""')}"`;
  }
  return safe;
}

export function renderCsvHeaderLine(columns: readonly ExportCsvColumn[]): string {
  const headers = [
    "submission_id",
    "submitted_at",
    "webhook_status",
    ...columns.map((c) => c.label),
  ];
  return `${headers.map((h) => neutralizeCsvCell(h)).join(",")}\r\n`;
}

export function renderCsvRowLine(
  columns: readonly ExportCsvColumn[],
  sub: SubmissionExportRow,
): string {
  const cells = [
    sub.id,
    sub.created_at,
    sub.webhook_status,
    ...columns.map((col) => resolveSubmissionCellValue(sub, col)),
  ];
  return `${cells.map((c) => neutralizeCsvCell(c)).join(",")}\r\n`;
}

/**
 * Exports form submissions as RFC 4180 CSV with CRLF line endings,
 * schema-evolution-aware column resolution, and OWASP formula-injection neutralization.
 */
export function exportSubmissionsToCsv(
  fields: readonly FormField[],
  submissions: readonly SubmissionExportRow[],
  extraHistoricalSnapshots: readonly (readonly FormField[])[] = [],
): string {
  const snapshots: (readonly FormField[])[] = [...extraHistoricalSnapshots];
  for (const sub of submissions) {
    if (sub.schema_fields && sub.schema_fields.length > 0) {
      snapshots.push(sub.schema_fields);
    }
  }
  const columns = buildExportColumns(fields, snapshots);
  let out = renderCsvHeaderLine(columns);
  for (const sub of submissions) {
    out += renderCsvRowLine(columns, sub);
  }
  return out;
}
