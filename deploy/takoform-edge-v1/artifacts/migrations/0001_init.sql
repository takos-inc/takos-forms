-- Takos Forms initial schema (Takoform Edge SQLiteDatabase 1.0.0 / Cloudflare D1)
CREATE TABLE IF NOT EXISTS forms (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  fields_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('draft', 'published', 'closed')),
  submit_label TEXT NOT NULL DEFAULT 'Submit',
  success_message TEXT NOT NULL DEFAULT 'Thank you for your submission.',
  webhook_url TEXT,
  rate_limit_per_hour INTEGER NOT NULL DEFAULT 30,
  submission_count INTEGER NOT NULL DEFAULT 0,
  revision INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_forms_updated ON forms (updated_at DESC, id ASC);

CREATE TABLE IF NOT EXISTS submissions (
  id TEXT PRIMARY KEY,
  form_id TEXT NOT NULL REFERENCES forms(id) ON DELETE CASCADE,
  form_revision INTEGER NOT NULL DEFAULT 1,
  schema_fields_json TEXT NOT NULL DEFAULT '[]',
  data_json TEXT NOT NULL,
  search_text TEXT NOT NULL DEFAULT '',
  client_ip_hash TEXT NOT NULL,
  user_agent TEXT NOT NULL DEFAULT '',
  webhook_status TEXT NOT NULL DEFAULT 'none' CHECK (webhook_status IN ('none', 'delivered', 'failed', 'blocked')),
  webhook_http_status INTEGER,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_submissions_form_created_id
  ON submissions (form_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits (window_start ASC);
