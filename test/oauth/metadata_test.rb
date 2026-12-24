# frozen_string_literal: true

require "test_helper"

class RodauthOauthServerMetadataTest < RodaIntegration
  include Rack::Test::Methods

  def test_oauth_server_metadata
    rodauth do
      oauth_application_scopes %w[read write]
    end
    setup_application
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["issuer"] == "http://www.example.com"
    assert json_body["authorization_endpoint"] == "http://www.example.com/authorize"
    assert json_body["token_endpoint"] == "http://www.example.com/token"
    assert json_body["scopes_supported"] == %w[read write]
    assert json_body["response_types_supported"] == %w[code]
    assert json_body["response_modes_supported"] == %w[query form_post]
    assert json_body["grant_types_supported"] == %w[refresh_token authorization_code]
    assert json_body["token_endpoint_auth_methods_supported"] == %w[client_secret_basic client_secret_post]

    # RFC 8414, section 2: unused optional metadata parameters MUST be omitted, not null
    refute json_body.key?("service_documentation")
    refute json_body.key?("ui_locales_supported")
    refute json_body.key?("op_policy_uri")
    refute json_body.key?("op_tos_uri")
    assert(json_body.values.none?(&:nil?))
  end

  def test_oauth_server_metadata_optional_fields
    rodauth do
      oauth_metadata_service_documentation "http://www.example.com/docs"
      oauth_metadata_ui_locales_supported %w[en pt]
      oauth_metadata_op_policy_uri "http://www.example.com/policy"
      oauth_metadata_op_tos_uri "http://www.example.com/tos"
    end
    setup_application
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["service_documentation"] == "http://www.example.com/docs"
    assert json_body["ui_locales_supported"] == %w[en pt]
    assert json_body["op_policy_uri"] == "http://www.example.com/policy"
    assert json_body["op_tos_uri"] == "http://www.example.com/tos"
  end

  def test_oauth_server_metadata_with_dynamic_registration
    rodauth do
      oauth_application_scopes %w[read write]
    end
    setup_application(:oauth_dynamic_client_registration)
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["registration_endpoint"] == "http://www.example.com/register"
  end

  def test_oauth_server_metadata_with_token_revocation
    rodauth do
      oauth_application_scopes %w[read write]
    end
    setup_application(:oauth_token_revocation)
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["revocation_endpoint"] == "http://www.example.com/revoke"
    # defaults to client_secret_basic, and unused parameters must be omitted rather than null
    refute json_body.key?("revocation_endpoint_auth_methods_supported")
  end

  def test_oauth_server_metadata_with_token_introspection
    rodauth do
      oauth_application_scopes %w[read write]
    end
    setup_application(:oauth_token_introspection)
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["introspection_endpoint"] == "http://www.example.com/introspect"
  end

  def test_oauth_server_metadata_with_pushed_authorization_request
    setup_application(:oauth_pushed_authorization_request)
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["pushed_authorization_request_endpoint"] == "http://www.example.com/par"
    assert json_body["require_pushed_authorization_requests"] == false
  end

  def test_oauth_server_metadata_with_pkce
    rodauth do
      oauth_application_scopes %w[read write]
    end
    setup_application(:oauth_pkce)
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["code_challenge_methods_supported"] == %w[S256 plain]
  end

  def test_oauth_server_metadata_with_pkce_plain_allowed
    rodauth do
      oauth_application_scopes %w[read write]
      oauth_pkce_allow_plain_method true
    end
    setup_application(:oauth_pkce)
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["code_challenge_methods_supported"] == %w[S256 plain]
  end

  def test_oauth_server_metadata_with_implicit_grant
    rodauth do
      oauth_application_scopes %w[read write]
    end
    setup_application(:oauth_implicit_grant)
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["scopes_supported"] == %w[read write]
    assert json_body["response_types_supported"] == %w[code token]
    assert json_body["response_modes_supported"] == %w[query form_post fragment]
    assert json_body["grant_types_supported"] == %w[refresh_token authorization_code implicit]
  end

  def test_oauth_server_metadata_with_client_credentials_grant
    rodauth do
      oauth_application_scopes %w[read write]
    end
    setup_application(:oauth_client_credentials_grant)
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["scopes_supported"] == %w[read write]
    assert json_body["response_types_supported"] == %w[code]
    assert json_body["response_modes_supported"] == %w[query form_post]
    assert json_body["grant_types_supported"] == %w[refresh_token authorization_code client_credentials]
  end

  def test_oauth_server_metadata_with_device_code_grant
    setup_application(:oauth_device_code_grant)
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["grant_types_supported"] == %w[refresh_token authorization_code urn:ietf:params:oauth:grant-type:device_code]
    assert json_body["device_authorization_endpoint"] == "http://www.example.com/device-authorization"
  end

  def test_oauth_server_metadata_with_route_prefix
    rodauth do
      prefix "/auth"
      oauth_application_scopes %w[read write]
    end
    setup_application(
      :oauth_dynamic_client_registration,
      :oauth_token_revocation,
      :oauth_token_introspection
    )
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["issuer"] == "http://www.example.com"
    assert json_body["authorization_endpoint"] == "http://www.example.com/auth/authorize"
    assert json_body["token_endpoint"] == "http://www.example.com/auth/token"
    assert json_body["registration_endpoint"] == "http://www.example.com/auth/register"
    assert json_body["revocation_endpoint"] == "http://www.example.com/auth/revoke"
    assert json_body["introspection_endpoint"] == "http://www.example.com/auth/introspect"
  end

  def test_oauth_server_metadata_with_tls_client_auth
    rodauth do
      oauth_tls_client_certificate_bound_access_tokens true
    end
    setup_application(:oauth_tls_client_auth)
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["token_endpoint_auth_methods_supported"].include?("tls_client_auth")
    assert json_body["tls_client_certificate_bound_access_tokens"] == true
  end

  def test_oauth_server_metadata_with_jwt_bearer_grant
    rodauth do
      oauth_applications_client_secret_hash_column nil
    end
    setup_application(:oauth_jwt_bearer_grant)
    get("/.well-known/oauth-authorization-server")

    assert last_response.status == 200
    assert json_body["token_endpoint_auth_methods_supported"].include?("client_secret_jwt")
    assert json_body["token_endpoint_auth_methods_supported"].include?("private_key_jwt")
    if ENV["JWT_LIB"] == "json/jwt"
      assert json_body["token_endpoint_auth_signing_alg_values_supported"] == %w[HS256 HS384 HS512 RS256 RS384 RS512 PS256
                                                                                 PS384 PS512 ES256 ES384 ES512 ES256K]
    else
      assert json_body["token_endpoint_auth_signing_alg_values_supported"] == %w[HS256 HS384 HS512 HS512256 RS256 RS384 RS512
                                                                                 ED25519 ES256 ES384 ES512 PS256 PS384 PS512]
    end
  end

  private

  def setup_application(*, **)
    super(*, **, &:load_oauth_server_metadata_route)
  end
end
