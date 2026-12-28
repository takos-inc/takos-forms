mock_provider "edge" {}
mock_provider "random" {}

run "default_variables_fail_closed" {
  command = plan

  expect_failures = [
    terraform_data.config_guard,
  ]
}

run "partial_oidc_issuer_only_rejected" {
  command = plan

  variables {
    takosumi_accounts_issuer_url = "https://accounts.example.test"
  }

  expect_failures = [
    terraform_data.config_guard,
  ]
}

run "partial_oidc_client_id_only_rejected" {
  command = plan

  variables {
    takosumi_accounts_client_id = "client-123"
  }

  expect_failures = [
    terraform_data.config_guard,
  ]
}

run "partial_oidc_owner_sub_only_rejected" {
  command = plan

  variables {
    takosumi_accounts_owner_sub = "owner-sub-123"
  }

  expect_failures = [
    terraform_data.config_guard,
  ]
}

run "partial_oidc_redirect_uri_only_rejected" {
  command = plan

  variables {
    takosumi_accounts_redirect_uri = "https://forms.example.test/api/auth/callback"
  }

  expect_failures = [
    terraform_data.config_guard,
  ]
}

run "partial_oidc_client_secret_only_rejected" {
  command = plan

  variables {
    takosumi_accounts_client_secret = "oidc-client-secret-value"
  }

  expect_failures = [
    terraform_data.config_guard,
  ]
}

run "partial_oidc_with_allow_unauthenticated_still_rejected" {
  command = plan

  variables {
    takosumi_accounts_issuer_url = "https://accounts.example.test"
    allow_unauthenticated_access = true
  }

  expect_failures = [
    terraform_data.config_guard,
  ]
}

run "partial_oidc_with_app_access_token_still_rejected" {
  command = plan

  variables {
    takosumi_accounts_owner_sub = "owner-sub-123"
    app_access_token            = "standalone-access-token"
  }

  expect_failures = [
    terraform_data.config_guard,
  ]
}

run "complete_oidc_succeeds_and_allocates_session_secret" {
  command = plan

  variables {
    takosumi_accounts_issuer_url = "https://accounts.example.test"
    takosumi_accounts_client_id  = "client-123"
    takosumi_accounts_owner_sub  = "owner-sub-123"
  }

  assert {
    condition     = length(random_bytes.app_session_secret) == 1
    error_message = "Expected APP_SESSION_SECRET to be auto-generated for OIDC mode."
  }
}

run "app_access_token_succeeds_and_allocates_session_secret" {
  command = plan

  variables {
    app_access_token = "standalone-access-token"
  }

  assert {
    condition     = length(random_bytes.app_session_secret) == 1
    error_message = "Expected APP_SESSION_SECRET to be auto-generated for app_access_token mode."
  }
}

run "explicit_allow_unauthenticated_opt_in_succeeds" {
  command = plan

  variables {
    allow_unauthenticated_access = true
  }

  assert {
    condition     = length(random_bytes.app_session_secret) == 0
    error_message = "Expected no APP_SESSION_SECRET allocation when explicitly running unauthenticated."
  }
}
