# frozen_string_literal: true

require "test_helper"

class RodauthOauthOidcServerMetadataTest < OIDCIntegration
  include Rack::Test::Methods
  include TestSchemas::Methods

  def test_oidc_openid_configuration
    rsa_private = OpenSSL::PKey::RSA.generate(2048)
    rodauth do
      oauth_application_scopes %w[openid email]
      oauth_jwt_keys("RS256" => rsa_private)
    end
    setup_application
    get("/.well-known/openid-configuration")

    validate_metadata(json_body)
    assert json_body["response_types_supported"] == [
      "code", "token", "id_token", "none",
      "code id_token",
      "code token",
      "id_token token",
      "code id_token token"
    ]
    assert !json_body["end_session_endpoint"]
    assert json_body["token_endpoint_auth_signing_alg_values_supported"] == %w[RS256]
    assert json_body["scopes_supported"] == %w[openid email]
    assert json_body["claim_types_supported"] == %w[normal]
    assert json_body["claims_supported"] == %w[sub iss iat exp aud auth_time email email_verified]

    if ENV["JWT_LIB"] == "json/jwt"
      assert json_body["request_object_signing_alg_values_supported"] == %w[HS256 HS384 HS512 RS256 RS384 RS512 PS256
                                                                            PS384 PS512 ES256 ES384 ES512 ES256K]
    else
      assert json_body["request_object_signing_alg_values_supported"] == %w[HS256 HS384 HS512 HS512256 RS256 RS384 RS512
                                                                            ED25519 ES256 ES384 ES512 PS256 PS384 PS512]
    end
  end

  def test_oidc_metadata_openid_configuration_cors
    rodauth do
      oauth_application_scopes %w[openid email.email]
    end
    setup_application

    options("/.well-known/openid-configuration")

    assert last_response.status == 200
    assert last_response.headers["Access-Control-Allow-Origin"] == "*"
    assert last_response.headers["Access-Control-Allow-Methods"] == "GET, OPTIONS"
    assert last_response.headers["Access-Control-Max-Age"] == "3600"
  end

  def test_filters_out_invalid_fields
    rsa_private = OpenSSL::PKey::RSA.generate(2048)
    rodauth do
      oauth_jwt_keys("RS256" => rsa_private)
      oauth_application_scopes %w[openid email]
    end
    setup_application
    get("/.well-known/openid-configuration")

    assert_schema :oidc_configuration_response, json_body
    validate_metadata(json_body)
    assert json_body["scopes_supported"] == %w[openid email]
    assert !json_body.key?("code_challenge_methods_supported")
    assert !json_body.key?("revocation_endpoint_auth_methods_supported")
  end

  def test_oidc_metadata_openid_configuration_sub_scopes
    rodauth do
      oauth_application_scopes %w[openid email.email]
    end
    setup_application

    get("/.well-known/openid-configuration")

    assert last_response.status == 200

    validate_metadata(json_body)
    assert json_body["scopes_supported"] == %w[openid email.email]
    assert json_body["claims_supported"] == %w[sub iss iat exp aud auth_time email]
  end

  def test_oidc_metadata_openid_configuration_self_issued
    setup_application(:oidc_self_issued)

    get("/.well-known/openid-configuration")

    assert last_response.status == 200

    validate_metadata(json_body)
    assert json_body["response_types_supported"] == ["id_token"]
    assert json_body["request_object_signing_alg_values_supported"] == %w[none RS256]
  end

  def test_oidc_metadata_openid_configuration_rp_initiated_logout
    setup_application(:oidc_rp_initiated_logout)

    get("/.well-known/openid-configuration")

    assert last_response.status == 200

    validate_metadata(json_body)
    assert json_body["end_session_endpoint"] == "http://www.example.com/oidc-logout"
  end

  def test_oidc_metadata_openid_configuration_frontchannel_logout
    setup_application(:oidc_frontchannel_logout)

    get("/.well-known/openid-configuration")

    assert last_response.status == 200

    validate_metadata(json_body)
    assert !json_body["end_session_endpoint"]
    assert json_body["frontchannel_logout_supported"] == true
    assert json_body["frontchannel_logout_session_supported"] == true
  end

  def test_oidc_metadata_openid_configuration_backchannel_logout
    setup_application(:oidc_backchannel_logout)

    get("/.well-known/openid-configuration")

    assert last_response.status == 200

    validate_metadata(json_body)
    assert json_body["backchannel_logout_supported"] == true
    assert json_body["backchannel_logout_session_supported"] == true
  end

  private

  def setup_application(*, **)
    rodauth do
      get_oidc_account_last_login_at do
        Time.now - 60
      end
    end
    super(*, **, &:load_openid_configuration_route)
  end

  def validate_metadata(json_body)
    assert json_body["issuer"] == "http://www.example.com"
    assert json_body["authorization_endpoint"] == "http://www.example.com/authorize"
    assert json_body["token_endpoint"] == "http://www.example.com/token"
    assert json_body["userinfo_endpoint"] == "http://www.example.com/userinfo"
    assert json_body["jwks_uri"] == "http://www.example.com/jwks"
    assert json_body["response_modes_supported"] == %w[query form_post fragment]
    assert json_body["grant_types_supported"] == %w[refresh_token authorization_code implicit]
    assert json_body["subject_types_supported"] == %w[public pairwise]

    assert json_body["token_endpoint_auth_methods_supported"] == %w[client_secret_basic client_secret_post]

    # assert json_body["display_values_supported"] == %w[RS256]
    # unused optional metadata parameters must be omitted, not null
    refute json_body.key?("service_documentation")
    refute json_body.key?("op_policy_uri")
    assert(json_body.values.none?(&:nil?))
  end
end
