/**
 * Takos Forms — Pure DOM (zero innerHTML) owner dashboard + public submission client.
 */

import {
  buildExportColumns,
  resolveSubmissionCellValue,
  type FormField,
  type FormFieldType,
  type FormStatus,
} from "../shared/schema";

interface EditableFormField {
  id: string;
  name: string;
  label: string;
  type: FormFieldType;
  required: boolean;
  placeholder?: string;
  options?: string[];
  maxLength?: number;
  min?: number;
  max?: number;
}

interface FormRecord {
  id: string;
  slug: string;
  title: string;
  description: string;
  fields: EditableFormField[];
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

interface SubmissionRecord {
  id: string;
  form_id: string;
  form_revision: number;
  schema_fields: FormField[];
  data: Record<string, string | number | boolean | null>;
  webhook_status: string;
  webhook_http_status: number | null;
  created_at: string;
}

interface AuthStatus {
  authenticated: boolean;
  authMode: "oidc" | "token" | "open" | "locked";
  loginUrl: string | null;
}

const FORMS_PAGE_SIZE = 50;
const SUBS_PAGE_SIZE = 30;
let subLoadSeq = 0;
let subLoadController: AbortController | null = null;
let subSearchTimer: number | undefined;

const state = {
  auth: null as AuthStatus | null,
  forms: [] as FormRecord[],
  formsTotal: 0,
  loadingMoreForms: false,
  selectedFormId: null as string | null,
  activeTab: "builder" as "builder" | "submissions",
  draftForm: null as FormRecord | null,
  submissions: [] as SubmissionRecord[],
  subsTotal: 0,
  loadingMoreSubs: false,
  subQuery: "",
  message: "",
  error: "",
  theme: (localStorage.getItem("takos-forms-theme") === "dark" ? "dark" : "light") as "light" | "dark",
};

function applyTheme(): void {
  document.documentElement.setAttribute("data-theme", state.theme);
  localStorage.setItem("takos-forms-theme", state.theme);
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string>,
  ...children: (Node | string | null | undefined)[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
  });
  const data = (await res.json()) as T & { error?: string; fieldErrors?: Record<string, string> };
  if (!res.ok) {
    throw new Error(data.error ?? `Request failed (${res.status})`);
  }
  return data;
}

// ---------------------------------------------------------------------------
// Public Form Page (/f/:slug)
// ---------------------------------------------------------------------------

async function runPublicFormPage(slug: string): Promise<void> {
  const root = document.getElementById("app");
  if (!root) return;
  root.replaceChildren(
    el("div", { class: "public-wrap" }, el("div", { class: "public-card" }, "Loading form...")),
  );

  try {
    const { form } = await api<{ form: FormRecord }>(`/api/public/forms/${encodeURIComponent(slug)}`);
    renderPublicForm(root, form);
  } catch (err) {
    root.replaceChildren(
      el(
        "div",
        { class: "public-wrap" },
        el(
          "div",
          { class: "public-card" },
          el("h1", { class: "public-title" }, "Form unavailable"),
          el("p", { class: "public-desc" }, err instanceof Error ? err.message : "Form not found."),
        ),
      ),
    );
  }
}

function renderPublicForm(root: HTMLElement, form: FormRecord): void {
  const card = el(
    "div",
    { class: "public-card" },
    el("h1", { class: "public-title" }, form.title),
    form.description ? el("p", { class: "public-desc" }, form.description) : null,
  );

  if (form.status !== "published") {
    card.append(el("p", { class: "status-line" }, "This form is currently closed to new responses."));
    root.replaceChildren(el("div", { class: "public-wrap" }, card));
    return;
  }

  const formEl = el("form", { class: "public-form" });
  const inputs = new Map<string, HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>();

  // Honeypot field (hidden from humans)
  const hpInput = el("input", {
    type: "text",
    name: "_hp_website",
    tabindex: "-1",
    autocomplete: "off",
  });
  formEl.append(el("div", { class: "hp-field", "aria-hidden": "true" }, hpInput));

  for (const field of form.fields) {
    const labelText = field.required ? `${field.label} *` : field.label;
    if (field.type === "checkbox") {
      const cb = el("input", { type: "checkbox", name: field.name });
      if (field.required) cb.required = true;
      inputs.set(field.name, cb);
      formEl.append(el("label", { class: "checkbox-row" }, cb, labelText));
      continue;
    }

    let control: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;
    if (field.type === "textarea") {
      const attrs: Record<string, string> = {
        class: "textarea",
        name: field.name,
        rows: "4",
        placeholder: field.placeholder ?? "",
      };
      if (field.maxLength !== undefined) attrs.maxlength = String(field.maxLength);
      control = el("textarea", attrs);
    } else if (field.type === "select") {
      const sel = el("select", { class: "select", name: field.name });
      sel.append(el("option", { value: "" }, "Select an option..."));
      for (const opt of field.options ?? []) {
        sel.append(el("option", { value: opt }, opt));
      }
      control = sel;
    } else {
      const attrs: Record<string, string> = {
        class: "input",
        type: field.type === "email" ? "email" : field.type === "number" ? "number" : "text",
        name: field.name,
        placeholder: field.placeholder ?? "",
      };
      if (field.type === "number") {
        attrs.step = "any";
        if (field.min !== undefined) attrs.min = String(field.min);
        if (field.max !== undefined) attrs.max = String(field.max);
      } else if (field.maxLength !== undefined) {
        attrs.maxlength = String(field.maxLength);
      }
      control = el("input", attrs);
    }
    if (field.required) control.required = true;
    inputs.set(field.name, control);
    formEl.append(el("label", { class: "field-label" }, labelText, control));
  }

  const errEl = el("div", { class: "text-danger" });
  const submitBtn = el(
    "button",
    { class: "btn btn-primary", type: "submit" },
    form.submit_label || "Submit",
  );
  formEl.append(errEl, submitBtn);

  formEl.addEventListener("submit", async (e) => {
    e.preventDefault();
    errEl.textContent = "";
    submitBtn.disabled = true;

    const payload: Record<string, unknown> = {
      _hp_website: hpInput.value,
    };
    for (const field of form.fields) {
      const ctrl = inputs.get(field.name);
      if (!ctrl) continue;
      if (field.type === "checkbox" && ctrl instanceof HTMLInputElement) {
        payload[field.name] = ctrl.checked;
      } else {
        payload[field.name] = ctrl.value;
      }
    }

    try {
      const res = await fetch(`/api/public/forms/${encodeURIComponent(form.slug)}/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as {
        message?: string;
        error?: string;
        fieldErrors?: Record<string, string>;
      };
      if (!res.ok) {
        const details = data.fieldErrors ? Object.values(data.fieldErrors).join(" · ") : "";
        errEl.textContent = details || data.error || "Submission failed.";
        submitBtn.disabled = false;
        return;
      }
      card.replaceChildren(
        el("h1", { class: "public-title" }, form.title),
        el("p", { class: "text-ok" }, data.message ?? form.success_message),
      );
    } catch {
      errEl.textContent = "Network error while submitting form.";
      submitBtn.disabled = false;
    }
  });

  card.append(formEl);
  root.replaceChildren(el("div", { class: "public-wrap" }, card));
}

// ---------------------------------------------------------------------------
// Owner Dashboard (/)
// ---------------------------------------------------------------------------

async function loadForms(): Promise<void> {
  const res = await api<{ forms: FormRecord[]; total: number }>(
    `/api/forms?limit=${FORMS_PAGE_SIZE}&offset=0`,
  );
  state.forms = res.forms;
  state.formsTotal = res.total;
  if (!state.selectedFormId && state.forms.length > 0) {
    selectForm(state.forms[0]!);
  } else if (state.selectedFormId) {
    const found = state.forms.find((f) => f.id === state.selectedFormId);
    if (found) {
      state.draftForm = structuredClone(found);
    } else {
      state.selectedFormId = null;
      state.draftForm = null;
      state.submissions = [];
      state.subsTotal = 0;
    }
  }
  renderDashboard();
}

async function loadMoreForms(): Promise<void> {
  if (state.loadingMoreForms || state.forms.length >= state.formsTotal) return;
  state.loadingMoreForms = true;
  renderDashboard();
  try {
    const res = await api<{ forms: FormRecord[]; total: number }>(
      `/api/forms?limit=${FORMS_PAGE_SIZE}&offset=${state.forms.length}`,
    );
    const seen = new Set(state.forms.map((f) => f.id));
    for (const f of res.forms) {
      if (!seen.has(f.id)) state.forms.push(f);
    }
    state.formsTotal = res.total;
  } finally {
    state.loadingMoreForms = false;
    renderDashboard();
  }
}

function selectForm(form: FormRecord): void {
  const changed = state.selectedFormId !== form.id;
  state.selectedFormId = form.id;
  state.draftForm = structuredClone(form);
  if (changed) {
    subLoadController?.abort();
    subLoadSeq++;
    state.submissions = [];
    state.subsTotal = 0;
    state.subQuery = "";
  }
  if (state.activeTab === "submissions") {
    void loadSubmissions();
  }
}

async function loadSubmissions(): Promise<void> {
  const targetFormId = state.selectedFormId;
  if (!targetFormId) return;
  subLoadController?.abort();
  const ctrl = new AbortController();
  subLoadController = ctrl;
  const seq = ++subLoadSeq;
  const querySnap = state.subQuery.trim();

  const params = new URLSearchParams({ limit: String(SUBS_PAGE_SIZE), offset: "0" });
  if (querySnap) params.set("q", querySnap);

  try {
    const res = await api<{ submissions: SubmissionRecord[]; total: number }>(
      `/api/forms/${encodeURIComponent(targetFormId)}/submissions?${params.toString()}`,
      { signal: ctrl.signal },
    );
    if (seq !== subLoadSeq || state.selectedFormId !== targetFormId) return;
    state.submissions = res.submissions;
    state.subsTotal = res.total;
    renderDashboard();
  } catch (err) {
    if (ctrl.signal.aborted || seq !== subLoadSeq) return;
    state.error = err instanceof Error ? err.message : "Failed to load submissions";
    renderDashboard();
  }
}

async function loadMoreSubmissions(): Promise<void> {
  const targetFormId = state.selectedFormId;
  if (!targetFormId || state.loadingMoreSubs || state.submissions.length >= state.subsTotal) return;
  const seq = subLoadSeq;
  state.loadingMoreSubs = true;
  renderDashboard();

  const params = new URLSearchParams({
    limit: String(SUBS_PAGE_SIZE),
    offset: String(state.submissions.length),
  });
  if (state.subQuery.trim()) params.set("q", state.subQuery.trim());

  try {
    const res = await api<{ submissions: SubmissionRecord[]; total: number }>(
      `/api/forms/${encodeURIComponent(targetFormId)}/submissions?${params.toString()}`,
      subLoadController ? { signal: subLoadController.signal } : undefined,
    );
    if (seq !== subLoadSeq || state.selectedFormId !== targetFormId) return;
    const seen = new Set(state.submissions.map((s) => s.id));
    for (const s of res.submissions) {
      if (!seen.has(s.id)) state.submissions.push(s);
    }
    state.subsTotal = res.total;
  } finally {
    if (seq === subLoadSeq) {
      state.loadingMoreSubs = false;
      renderDashboard();
    }
  }
}

function renderAuthGate(root: HTMLElement): void {
  const auth = state.auth!;
  const box = el("div", { class: "auth-gate" });
  box.append(
    el("div", { class: "brand-id" }, el("img", { src: "/icon.svg", alt: "Takos Forms" }), "Takos Forms"),
  );
  if (auth.authMode === "oidc" && auth.loginUrl) {
    box.append(
      el("p", { class: "status-line" }, "Sign in with your Takosumi workspace account to manage forms."),
      el("a", { class: "btn btn-primary", href: auth.loginUrl }, "Sign in"),
    );
  } else if (auth.authMode === "token") {
    const tokenInput = el("input", { class: "input", type: "password", placeholder: "Access token" });
    const errEl = el("div", { class: "text-danger" });
    const form = el(
      "form",
      { class: "public-form" },
      tokenInput,
      errEl,
      el("button", { class: "btn btn-primary", type: "submit" }, "Unlock"),
    );
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/auth/token-login", {
          method: "POST",
          body: JSON.stringify({ token: tokenInput.value }),
        });
        await bootstrap();
      } catch (err) {
        errEl.textContent = err instanceof Error ? err.message : "Sign-in failed";
      }
    });
    box.append(el("p", { class: "status-line" }, "Enter your workspace access token to continue."), form);
  } else {
    box.append(
      el(
        "p",
        { class: "status-line" },
        "Access is locked. Configure OIDC, APP_ACCESS_TOKEN, or ALLOW_UNAUTHENTICATED_ACCESS=1.",
      ),
    );
  }
  root.replaceChildren(box);
}

function renderBuilder(draft: FormRecord): HTMLElement {
  const wrap = el("div", { class: "workspace-body" });

  // Settings card
  const titleIn = el("input", { class: "input", value: draft.title, maxlength: "200" });
  titleIn.addEventListener("input", () => {
    draft.title = titleIn.value;
  });
  const slugIn = el("input", { class: "input mono", value: draft.slug, maxlength: "64" });
  slugIn.addEventListener("input", () => {
    draft.slug = slugIn.value;
  });
  const descIn = el("textarea", { class: "textarea", rows: "2" });
  descIn.value = draft.description;
  descIn.addEventListener("input", () => {
    draft.description = descIn.value;
  });
  const statusSel = el("select", { class: "select" });
  for (const st of ["published", "draft", "closed"] as FormStatus[]) {
    const opt = el("option", { value: st }, st);
    if (st === draft.status) opt.selected = true;
    statusSel.append(opt);
  }
  statusSel.addEventListener("change", () => {
    draft.status = statusSel.value as FormStatus;
  });

  const rateIn = el("input", {
    class: "input",
    type: "number",
    min: "1",
    max: "500",
    value: String(draft.rate_limit_per_hour),
  });
  rateIn.addEventListener("input", () => {
    const n = Number(rateIn.value);
    if (Number.isInteger(n) && n >= 1 && n <= 500) draft.rate_limit_per_hour = n;
  });

  const webhookIn = el("input", {
    class: "input mono",
    type: "url",
    value: draft.webhook_url ?? "",
    placeholder: "https://hooks.example.org/submissions (optional, HTTPS only)",
  });
  webhookIn.addEventListener("input", () => {
    draft.webhook_url = webhookIn.value.trim() || null;
  });

  const successIn = el("input", { class: "input", value: draft.success_message, maxlength: "500" });
  successIn.addEventListener("input", () => {
    draft.success_message = successIn.value;
  });

  wrap.append(
    el(
      "section",
      { class: "card" },
      el("h2", { class: "card-title" }, "Form configuration"),
      el(
        "div",
        { class: "grid-2" },
        el("label", { class: "field-label" }, "Title", titleIn),
        el("label", { class: "field-label" }, "Public slug (/f/<slug>)", slugIn),
      ),
      el("label", { class: "field-label" }, "Description", descIn),
      el(
        "div",
        { class: "grid-2" },
        el("label", { class: "field-label" }, "Status", statusSel),
        el("label", { class: "field-label" }, "Rate limit (per IP / hour)", rateIn),
      ),
      el("label", { class: "field-label" }, "Success message", successIn),
      el("label", { class: "field-label" }, "Webhook URL (SSRF-guarded HTTPS)", webhookIn),
    ),
  );

  // Fields builder card
  const fieldsCard = el("section", { class: "card" });
  const addFieldBtn = el("button", { class: "btn btn-sm", type: "button" }, "+ Add field");
  addFieldBtn.addEventListener("click", () => {
    const idx = draft.fields.length + 1;
    draft.fields.push({
      id: `fld_${Date.now()}_${idx}`,
      name: `field_${idx}`,
      label: `Field ${idx}`,
      type: "text",
      required: false,
    });
    renderDashboard();
  });
  fieldsCard.append(
    el(
      "div",
      { class: "row-gap" },
      el("h2", { class: "card-title" }, `Fields (${draft.fields.length})`),
      addFieldBtn,
    ),
  );

  draft.fields.forEach((field, idx) => {
    const lblIn = el("input", { class: "input", value: field.label, placeholder: "Label" });
    lblIn.addEventListener("input", () => {
      field.label = lblIn.value;
    });
    const nameIn = el("input", { class: "input mono", value: field.name, placeholder: "field_name" });
    nameIn.addEventListener("input", () => {
      field.name = nameIn.value;
    });
    const typeSel = el("select", { class: "select" });
    for (const t of ["text", "textarea", "email", "number", "select", "checkbox"] as FormFieldType[]) {
      const opt = el("option", { value: t }, t);
      if (t === field.type) opt.selected = true;
      typeSel.append(opt);
    }
    typeSel.addEventListener("change", () => {
      field.type = typeSel.value as FormFieldType;
      if (field.type === "select" && (!field.options || field.options.length === 0)) {
        field.options = ["Option A", "Option B"];
      }
      renderDashboard();
    });

    const reqCb = el("input", { type: "checkbox" });
    reqCb.checked = field.required;
    reqCb.addEventListener("change", () => {
      field.required = reqCb.checked;
    });

    const removeBtn = el("button", { class: "btn btn-danger btn-sm", type: "button" }, "Remove");
    removeBtn.addEventListener("click", () => {
      draft.fields.splice(idx, 1);
      renderDashboard();
    });

    const row = el(
      "div",
      { class: "field-editor-row" },
      el("div", { class: "field-editor-top" }, lblIn, nameIn, typeSel, removeBtn),
      el("label", { class: "checkbox-row" }, reqCb, "Required"),
    );

    if (field.type === "select") {
      const optsIn = el("input", {
        class: "input",
        value: (field.options ?? []).join(", "),
        placeholder: "Comma-separated options (Option A, Option B)",
      });
      optsIn.addEventListener("input", () => {
        field.options = optsIn.value
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
      });
      row.append(el("label", { class: "field-label" }, "Options (comma-separated)", optsIn));
    }

    fieldsCard.append(row);
  });

  wrap.append(fieldsCard);

  // Actions
  const saveBtn = el("button", { class: "btn btn-primary", type: "button" }, "Save form");
  saveBtn.addEventListener("click", async () => {
    state.error = "";
    state.message = "";
    try {
      const res = await api<{ form: FormRecord }>(`/api/forms/${encodeURIComponent(draft.id)}`, {
        method: "PATCH",
        body: JSON.stringify({
          title: draft.title,
          slug: draft.slug,
          description: draft.description,
          fields: draft.fields,
          status: draft.status,
          submit_label: draft.submit_label,
          success_message: draft.success_message,
          webhook_url: draft.webhook_url,
          rate_limit_per_hour: draft.rate_limit_per_hour,
          expected_revision: draft.revision,
        }),
      });
      state.message = "Form saved.";
      state.draftForm = structuredClone(res.form);
      await loadForms();
    } catch (err) {
      state.error = err instanceof Error ? err.message : "Save failed";
      renderDashboard();
    }
  });

  const delBtn = el("button", { class: "btn btn-danger", type: "button" }, "Delete form");
  delBtn.addEventListener("click", async () => {
    await api(`/api/forms/${encodeURIComponent(draft.id)}`, { method: "DELETE" });
    state.selectedFormId = null;
    state.draftForm = null;
    state.submissions = [];
    state.subsTotal = 0;
    state.message = "";
    await loadForms();
  });

  wrap.append(el("div", { class: "row-gap" }, saveBtn, delBtn));
  if (state.message) wrap.append(el("div", { class: "text-ok" }, state.message));
  if (state.error) wrap.append(el("div", { class: "text-danger" }, state.error));

  return wrap;
}

function renderSubmissions(form: FormRecord): HTMLElement {
  const wrap = el("div", { class: "workspace-body" });

  const qInput = el("input", {
    class: "input",
    type: "search",
    placeholder: "Filter submissions...",
    value: state.subQuery,
  });
  qInput.addEventListener("input", () => {
    state.subQuery = qInput.value;
    clearTimeout(subSearchTimer);
    subSearchTimer = window.setTimeout(() => {
      void loadSubmissions();
    }, 180);
  });

  const csvLink = el(
    "a",
    { class: "btn btn-sm", href: `/api/forms/${encodeURIComponent(form.id)}/export?format=csv` },
    "Export CSV",
  );
  const jsonLink = el(
    "a",
    { class: "btn btn-sm", href: `/api/forms/${encodeURIComponent(form.id)}/export?format=json` },
    "Export JSON",
  );

  wrap.append(el("div", { class: "row-gap" }, qInput, csvLink, jsonLink));

  if (state.submissions.length === 0) {
    wrap.append(el("div", { class: "empty-state" }, "No submissions yet."));
    return wrap;
  }

  const columns = buildExportColumns(
    form.fields,
    state.submissions.map((s) => s.schema_fields).filter((arr) => arr.length > 0),
  );

  const table = el("table", { class: "sub-table" });
  const theadRow = el("tr", undefined, el("th", undefined, "Submitted"));
  for (const col of columns) theadRow.append(el("th", undefined, col.label));
  theadRow.append(el("th", undefined, "Webhook"), el("th", undefined, ""));
  table.append(el("thead", undefined, theadRow));

  const tbody = el("tbody");
  for (const sub of state.submissions) {
    const tr = el(
      "tr",
      undefined,
      el("td", { class: "mono" }, sub.created_at.replace("T", " ").slice(0, 19)),
    );
    for (const col of columns) {
      const val = resolveSubmissionCellValue(sub, col);
      tr.append(el("td", undefined, val === null || val === undefined ? "" : String(val)));
    }
    tr.append(el("td", undefined, el("span", { class: "badge" }, sub.webhook_status)));
    const delBtn = el("button", { class: "btn btn-danger btn-sm", type: "button" }, "Delete");
    delBtn.addEventListener("click", async () => {
      await api(
        `/api/forms/${encodeURIComponent(form.id)}/submissions/${encodeURIComponent(sub.id)}`,
        { method: "DELETE" },
      );
      await loadForms();
      await loadSubmissions();
    });
    tr.append(el("td", undefined, delBtn));
    tbody.append(tr);
  }
  table.append(tbody);
  wrap.append(el("section", { class: "card" }, table));

  if (state.submissions.length < state.subsTotal) {
    const moreBtn = el(
      "button",
      { class: "btn btn-sm", type: "button" },
      state.loadingMoreSubs
        ? "Loading..."
        : `Load more submissions (${state.submissions.length} of ${state.subsTotal})`,
    );
    moreBtn.disabled = state.loadingMoreSubs;
    moreBtn.addEventListener("click", () => {
      void loadMoreSubmissions();
    });
    wrap.append(el("div", { class: "empty-state" }, moreBtn));
  }

  return wrap;
}

function renderDashboard(): void {
  const root = document.getElementById("app");
  if (!root) return;
  if (!state.auth) {
    root.replaceChildren(el("div", { class: "empty-state" }, "Loading..."));
    return;
  }
  if (!state.auth.authenticated) {
    renderAuthGate(root);
    return;
  }

  const shell = el("div", { class: "shell" });

  // Sidebar
  const sidebar = el("aside", { class: "sidebar" });
  const themeBtn = el(
    "button",
    { class: "btn btn-sm", type: "button" },
    state.theme === "dark" ? "Light" : "Dark",
  );
  themeBtn.addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    applyTheme();
    renderDashboard();
  });
  sidebar.append(
    el(
      "div",
      { class: "brand-bar" },
      el("div", { class: "brand-id" }, el("img", { src: "/icon.svg", alt: "Takos Forms" }), "Takos Forms"),
      themeBtn,
    ),
  );

  const newBtn = el("button", { class: "btn btn-primary", type: "button" }, "+ New form");
  newBtn.addEventListener("click", async () => {
    const suffix = crypto.randomUUID().slice(0, 6);
    const res = await api<{ form: FormRecord }>("/api/forms", {
      method: "POST",
      body: JSON.stringify({
        title: `Contact Form ${suffix}`,
        slug: `contact-form-${suffix}`,
        fields: [
          { name: "name", label: "Name", type: "text", required: true },
          { name: "email", label: "Email", type: "email", required: true },
          { name: "message", label: "Message", type: "textarea", required: true },
        ],
      }),
    });
    selectForm(res.form);
    state.activeTab = "builder";
    await loadForms();
  });
  sidebar.append(el("div", { class: "sidebar-controls" }, newBtn));

  const list = el("div", { class: "form-list" });
  for (const f of state.forms) {
    const btn = el(
      "button",
      { class: `form-item${state.selectedFormId === f.id ? " active" : ""}`, type: "button" },
      el("div", { class: "form-item-title" }, f.title),
      el(
        "div",
        { class: "form-item-meta" },
        el("span", { class: `badge badge-${f.status}` }, f.status),
        el("span", undefined, `${f.submission_count} responses`),
      ),
    );
    btn.addEventListener("click", () => {
      state.message = "";
      state.error = "";
      selectForm(f);
      renderDashboard();
    });
    list.append(btn);
  }
  if (state.forms.length < state.formsTotal) {
    const moreFormsBtn = el(
      "button",
      { class: "btn btn-sm", type: "button" },
      state.loadingMoreForms
        ? "Loading..."
        : `Load more (${state.forms.length}/${state.formsTotal})`,
    );
    moreFormsBtn.disabled = state.loadingMoreForms;
    moreFormsBtn.addEventListener("click", () => {
      void loadMoreForms();
    });
    list.append(moreFormsBtn);
  }
  sidebar.append(list);

  const footer = el(
    "div",
    { class: "sidebar-footer" },
    el("span", { class: "status-line" }, `${state.formsTotal} form(s)`),
  );
  if (state.auth.authMode === "oidc" || state.auth.authMode === "token") {
    const outBtn = el("button", { class: "btn btn-sm", type: "button" }, "Sign out");
    outBtn.addEventListener("click", async () => {
      await api("/api/auth/logout", { method: "POST" });
      await bootstrap();
    });
    footer.append(outBtn);
  }
  sidebar.append(footer);

  // Main pane
  const main = el("main", { class: "main-pane" });
  if (!state.draftForm) {
    main.append(el("div", { class: "empty-state" }, "Create a form to start collecting submissions."));
  } else {
    const form = state.draftForm;
    const bTab = el(
      "button",
      { class: `tab-btn${state.activeTab === "builder" ? " active" : ""}`, type: "button" },
      "Builder",
    );
    bTab.addEventListener("click", () => {
      state.activeTab = "builder";
      renderDashboard();
    });
    const sTab = el(
      "button",
      { class: `tab-btn${state.activeTab === "submissions" ? " active" : ""}`, type: "button" },
      `Submissions (${form.submission_count})`,
    );
    sTab.addEventListener("click", async () => {
      state.activeTab = "submissions";
      await loadSubmissions();
    });

    const publicLink = el(
      "a",
      {
        class: "btn btn-sm",
        href: `/f/${encodeURIComponent(form.slug)}`,
        target: "_blank",
        rel: "noopener noreferrer",
      },
      `Open /f/${form.slug}`,
    );

    main.append(
      el(
        "header",
        { class: "toolbar" },
        el(
          "div",
          { class: "toolbar-left" },
          el("h1", { class: "toolbar-title" }, form.title),
          el("div", { class: "tabs" }, bTab, sTab),
        ),
        publicLink,
      ),
      state.activeTab === "builder" ? renderBuilder(form) : renderSubmissions(form),
    );
  }

  shell.append(sidebar, main);
  root.replaceChildren(shell);
}

async function bootstrap(): Promise<void> {
  applyTheme();
  const publicMatch = /^\/f\/([^/]+)$/u.exec(window.location.pathname);
  if (publicMatch) {
    try {
      await runPublicFormPage(decodeURIComponent(publicMatch[1]!));
    } catch {
      await runPublicFormPage(publicMatch[1]!);
    }
    return;
  }

  const res = await fetch("/api/auth/status");
  state.auth = (await res.json()) as AuthStatus;
  if (state.auth.authenticated) {
    await loadForms();
  } else {
    renderDashboard();
  }
}

void bootstrap();
