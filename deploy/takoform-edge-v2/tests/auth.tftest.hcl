mock_provider "edge" {}
mock_provider "random" {}

run "default_variables_fail_closed" {
  command = plan

  expect_failures = [
    edge_worker.worker,
  ]
}

run "partial_oidc_issuer_only_rejected" {
  command = plan

  variables {
    takosumi_accounts_issuer_url = "https://accounts.example.test"
  }

  expect_failures = [
    edge_worker.worker,
  ]
}

run "partial_oidc_client_id_only_rejected" {
  command = plan

  variables {
    takosumi_accounts_client_id = "client-123"
  }

  expect_failures = [
    edge_worker.worker,
  ]
}

run "partial_oidc_owner_sub_only_rejected" {
  command = plan

  variables {
    takosumi_accounts_owner_sub = "owner-sub-123"
  }

  expect_failures = [
    edge_worker.worker,
  ]
}

run "partial_oidc_redirect_uri_only_rejected" {
  command = plan

  variables {
    takosumi_accounts_redirect_uri = "https://forms.example.test/api/auth/callback"
  }

  expect_failures = [
    edge_worker.worker,
  ]
}

run "partial_oidc_client_secret_only_rejected" {
  command = plan

  variables {
    takosumi_accounts_client_secret = "oidc-client-secret-value"
  }

  expect_failures = [
    edge_worker.worker,
  ]
}

run "partial_oidc_with_allow_unauthenticated_still_rejected" {
  command = plan

  variables {
    takosumi_accounts_issuer_url = "https://accounts.example.test"
    allow_unauthenticated_access = true
  }

  expect_failures = [
    edge_worker.worker,
  ]
}

run "partial_oidc_with_app_access_token_still_rejected" {
  command = plan

  variables {
    takosumi_accounts_owner_sub = "owner-sub-123"
    app_access_token            = "standalone-access-token"
  }

  expect_failures = [
    edge_worker.worker,
  ]
}

run "complete_oidc_succeeds_without_unauth_flag" {
  command = plan

  variables {
    takosumi_accounts_issuer_url = "https://accounts.example.test"
    takosumi_accounts_client_id  = "client-123"
    takosumi_accounts_owner_sub  = "owner-sub-123"
  }

  assert {
    condition     = !contains(keys(edge_worker.worker.spec.vars), "ALLOW_UNAUTHENTICATED_ACCESS")
    error_message = "OIDC deployment must never inject ALLOW_UNAUTHENTICATED_ACCESS."
  }

  assert {
    condition     = edge_worker.worker.spec.vars["OIDC_ISSUER_URL"] == "https://accounts.example.test" && edge_worker.worker.spec.vars["OIDC_CLIENT_ID"] == "client-123" && edge_worker.worker.spec.vars["OIDC_OWNER_SUB"] == "owner-sub-123"
    error_message = "OIDC deployment must inject OIDC_ISSUER_URL, OIDC_CLIENT_ID, and OIDC_OWNER_SUB."
  }

  assert {
    condition     = contains(edge_worker.worker.spec.required_secrets, "APP_SESSION_SECRET")
    error_message = "OIDC deployment must declare APP_SESSION_SECRET as a required secret."
  }
}

run "complete_oidc_overrides_allow_unauthenticated" {
  command = plan

  variables {
    takosumi_accounts_issuer_url = "https://accounts.example.test"
    takosumi_accounts_client_id  = "client-123"
    allow_unauthenticated_access = true
  }

  assert {
    condition     = !contains(keys(edge_worker.worker.spec.vars), "ALLOW_UNAUTHENTICATED_ACCESS")
    error_message = "Complete OIDC configuration must override allow_unauthenticated_access."
  }
}

run "app_access_token_succeeds_without_unauth_flag" {
  command = plan

  variables {
    app_access_token = "standalone-access-token"
  }

  assert {
    condition     = !contains(keys(edge_worker.worker.spec.vars), "ALLOW_UNAUTHENTICATED_ACCESS")
    error_message = "app_access_token deployment must never inject ALLOW_UNAUTHENTICATED_ACCESS."
  }

  assert {
    condition     = contains(edge_worker.worker.spec.required_secrets, "APP_ACCESS_TOKEN") && contains(edge_worker.worker.spec.required_secrets, "APP_SESSION_SECRET")
    error_message = "app_access_token deployment must declare APP_ACCESS_TOKEN and APP_SESSION_SECRET."
  }
}

run "explicit_allow_unauthenticated_opt_in_succeeds" {
  command = plan

  variables {
    allow_unauthenticated_access = true
  }

  assert {
    condition     = edge_worker.worker.spec.vars["ALLOW_UNAUTHENTICATED_ACCESS"] == "1"
    error_message = "Explicit allow_unauthenticated_access = true must inject ALLOW_UNAUTHENTICATED_ACCESS = \"1\"."
  }
}
