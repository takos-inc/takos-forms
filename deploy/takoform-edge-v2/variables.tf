variable "project_name" {
  description = "Unique resource-name prefix (or Takosumi Capsule name) for this Takos Forms installation."
  type        = string
  default     = "takos-forms"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,50}[a-z0-9])?$", var.project_name))
    error_message = "project_name must be 1-52 lowercase letters, numbers, or hyphens, starting and ending with an alphanumeric character."
  }
}

variable "app_url" {
  description = "Optional explicit canonical HTTPS origin (no trailing slash). Leave empty to derive URLs from the assigned Worker URL."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.app_url == "" || can(regex("^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", var.app_url))
    error_message = "app_url must be empty or a lowercase https origin with no port, path, query, fragment, or trailing slash."
  }
}

# ---------------------------------------------------------------------------
# Immutable Worker/2.0.0 and SQLiteMigration/2.0.0 artifact manifests
# ---------------------------------------------------------------------------

variable "worker_manifest_url" {
  description = "Public HTTPS URL of the Worker/2.0.0 code JSON manifest for Takos Forms."
  type        = string
  default     = "https://raw.githubusercontent.com/takos-inc/takos-forms/0ceda4f1f5a4864c640c0457e9fc66d22cb9bcc4/deploy/takoform-edge-v1/artifacts/worker-manifest.json"
  nullable    = false

  validation {
    condition = (
      length(var.worker_manifest_url) <= 8192 &&
      can(regex("^https://[A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z0-9-]+(/[^?#[:space:]]*)?$", var.worker_manifest_url)) &&
      !can(regex("^https://[0-9]+(\\.[0-9]+){3}(/|$)", var.worker_manifest_url)) &&
      !can(regex("^https://[^/:?#]+\\.(localhost|local|internal|lan|home\\.arpa|test|invalid|example)(/|$)", lower(var.worker_manifest_url)))
    )
    error_message = "worker_manifest_url must be a public-DNS https URL with no port, credentials, query, or fragment."
  }
}

variable "worker_manifest_sha256" {
  description = "Lowercase 64-hex SHA-256 digest of worker-manifest.json."
  type        = string
  default     = "e735ef32f122b4e643ca687a96ad456403fff72ff37cd322e33575e922d78ffb"
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.worker_manifest_sha256))
    error_message = "worker_manifest_sha256 must be a 64-character lowercase hexadecimal SHA-256 digest."
  }
}

variable "assets_manifest_url" {
  description = "Public HTTPS URL of the Worker/2.0.0 static assets JSON manifest for Takos Forms UI assets."
  type        = string
  default     = "https://raw.githubusercontent.com/takos-inc/takos-forms/0ceda4f1f5a4864c640c0457e9fc66d22cb9bcc4/deploy/takoform-edge-v1/artifacts/assets-manifest.json"
  nullable    = false

  validation {
    condition = (
      length(var.assets_manifest_url) <= 8192 &&
      can(regex("^https://[A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z0-9-]+(/[^?#[:space:]]*)?$", var.assets_manifest_url)) &&
      !can(regex("^https://[0-9]+(\\.[0-9]+){3}(/|$)", var.assets_manifest_url)) &&
      !can(regex("^https://[^/:?#]+\\.(localhost|local|internal|lan|home\\.arpa|test|invalid|example)(/|$)", lower(var.assets_manifest_url)))
    )
    error_message = "assets_manifest_url must be a public-DNS https URL with no port, credentials, query, or fragment."
  }
}

variable "assets_manifest_sha256" {
  description = "Lowercase 64-hex SHA-256 digest of assets-manifest.json."
  type        = string
  default     = "212a6148e4629f36eec452ff846756d5b26578dbfc57d3880fd3e422042befd2"
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.assets_manifest_sha256))
    error_message = "assets_manifest_sha256 must be a 64-character lowercase hexadecimal SHA-256 digest."
  }
}

variable "schema_manifest_url" {
  description = "Public HTTPS URL of the SQLiteMigration/2.0.0 JSON manifest for Takos Forms."
  type        = string
  default     = "https://raw.githubusercontent.com/takos-inc/takos-forms/0ceda4f1f5a4864c640c0457e9fc66d22cb9bcc4/deploy/takoform-edge-v1/artifacts/schema-manifest.json"
  nullable    = false

  validation {
    condition = (
      length(var.schema_manifest_url) <= 8192 &&
      can(regex("^https://[A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z0-9-]+(/[^?#[:space:]]*)?$", var.schema_manifest_url)) &&
      !can(regex("^https://[0-9]+(\\.[0-9]+){3}(/|$)", var.schema_manifest_url)) &&
      !can(regex("^https://[^/:?#]+\\.(localhost|local|internal|lan|home\\.arpa|test|invalid|example)(/|$)", lower(var.schema_manifest_url)))
    )
    error_message = "schema_manifest_url must be a public-DNS https URL with no port, credentials, query, or fragment."
  }
}

variable "schema_manifest_sha256" {
  description = "Lowercase 64-hex SHA-256 digest of schema-manifest.json."
  type        = string
  default     = "388b07eb8747af857a8539c4fd3a71b0c7e9fed191d8560a9e7118ae73eed3f1"
  nullable    = false

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.schema_manifest_sha256))
    error_message = "schema_manifest_sha256 must be a 64-character lowercase hexadecimal SHA-256 digest."
  }
}

variable "takosumi_workspace_id" {
  description = "Optional Takosumi Workspace identifier."
  type        = string
  default     = ""
  nullable    = false
}

variable "app_capsule_id" {
  description = "Optional installed Takosumi Capsule ID."
  type        = string
  default     = ""
  nullable    = false
}

variable "takosumi_accounts_issuer_url" {
  description = "Optional bare HTTPS OIDC issuer origin for browser sign-in and MCP OAuth."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = trimspace(var.takosumi_accounts_issuer_url) == "" || can(regex("^https://[^/?#@[:space:]]+/?$", trimspace(var.takosumi_accounts_issuer_url)))
    error_message = "takosumi_accounts_issuer_url must be empty or a bare-origin https URL."
  }
}

variable "takosumi_accounts_client_id" {
  description = "Optional PKCE OIDC client ID."
  type        = string
  default     = ""
  nullable    = false
}

variable "takosumi_accounts_client_secret" {
  description = "Optional confidential OIDC client secret. Delivered write-only."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false
}

variable "takosumi_accounts_redirect_uri" {
  description = "Optional registered OIDC callback URI (<app_url>/api/auth/callback)."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = trimspace(var.takosumi_accounts_redirect_uri) == "" || can(regex("^https://[^/?#@[:space:]]+/api/auth/callback$", trimspace(var.takosumi_accounts_redirect_uri)))
    error_message = "takosumi_accounts_redirect_uri must be empty or an HTTPS /api/auth/callback URI."
  }
}

variable "takosumi_accounts_owner_sub" {
  description = "Optional pairwise owner subject restricting OIDC sign-in to a single owner account."
  type        = string
  default     = ""
  nullable    = false
}

variable "app_session_secret" {
  description = "Optional HMAC secret (>= 16 chars) sealing session cookies. Auto-generated via random_bytes when OIDC or app_access_token is enabled and this is empty."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false

  validation {
    condition     = trimspace(var.app_session_secret) == "" || length(trimspace(var.app_session_secret)) >= 16
    error_message = "app_session_secret must be empty or at least 16 characters."
  }
}

variable "app_access_token" {
  description = "Optional passphrase/bearer token gating the UI and /api/* when OIDC is not used. Delivered write-only."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false
}

variable "mcp_auth_token" {
  description = "Optional standalone bearer token protecting /mcp. Auto-generated via random_bytes when omitted unless mcp_allow_unauthenticated = true. Delivered write-only."
  type        = string
  default     = ""
  sensitive   = true
  nullable    = false
}

variable "allow_unauthenticated_access" {
  description = "Serve the Takos Forms owner UI and /api/* without authentication (local/private testing only). Disabled by default; automatically ignored when OIDC or app_access_token is configured."
  type        = bool
  default     = false
  nullable    = false
}

variable "mcp_allow_unauthenticated" {
  description = "Serve /mcp without authentication (local/private testing only). Disabled by default."
  type        = bool
  default     = false
  nullable    = false
}

variable "private_inputs_version" {
  description = "Opaque rotation marker bound to edge_worker.private_inputs_wo_version. Bump whenever rotating any write-only secret."
  type        = string
  default     = "1"
  nullable    = false

  validation {
    condition     = trimspace(var.private_inputs_version) != "" && length(var.private_inputs_version) <= 128
    error_message = "private_inputs_version must be a non-empty string of at most 128 characters."
  }
}
