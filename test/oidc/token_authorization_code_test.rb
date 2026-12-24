# frozen_string_literal: true

require "test_helper"

class RodauthOAuthOidcTokenAuthorizationCodeTest < OIDCIntegration
  include Rack::Test::Methods

  def test_token_authorization_code_with_nonce
    setup_application

    grant = oauth_grant(nonce: "NONCE")

    post("/token",
         client_id: oauth_application[:client_id],
         client_secret: "CLIENT_SECRET",
         grant_type: "authorization_code",
         code: grant[:code],
         redirect_uri: grant[:redirect_uri])

    assert last_response.status == 200
    assert last_response.headers["Content-Type"] == "application/json"

    assert !json_body["access_token"].nil?
    assert json_body["refresh_token"].nil?

    assert db[:oauth_grants].one?

    oauth_grant = db[:oauth_grants].first

    assert oauth_grant[:nonce] == "NONCE", "nonce should be passed to token"
  end

  def test_oidc_authorization_code_hmac_sha256_subject_pairwise
    secret = secret_code
    rodauth do
      oauth_jwt_keys("HS256" => secret)
      oauth_jwt_subject_type "pairwise"
    end
    setup_application

    post("/token",
         client_id: oauth_application[:client_id],
         client_secret: "CLIENT_SECRET",
         grant_type: "authorization_code",
         code: oauth_grant[:code],
         redirect_uri: oauth_grant[:redirect_uri])

    verify_response

    oauth_grant = verify_oauth_grant

    assert last_response.status == 200
    payload = verify_access_token_response(json_body, oauth_grant, secret_code, "HS256")
    # by default the subject type is public
    assert payload["sub"] != account[:id]

    # use token
    header "Authorization", "Bearer #{json_body['access_token']}"

    # valid token, and now we're getting somewhere
    get("/private")
    assert json_body["refresh_token"].nil?
  end

  def test_token_authorization_code_with_offline_access
    setup_application

    grant = oauth_grant(nonce: "NONCE", scopes: "openid offline_access")

    post("/token",
         client_id: oauth_application[:client_id],
         client_secret: "CLIENT_SECRET",
         grant_type: "authorization_code",
         code: grant[:code],
         redirect_uri: grant[:redirect_uri])

    assert last_response.status == 200
    assert last_response.headers["Content-Type"] == "application/json"

    assert !json_body["access_token"].nil?
    assert !json_body["refresh_token"].nil?

    assert db[:oauth_grants].one?

    oauth_grant = db[:oauth_grants].first

    assert oauth_grant[:nonce] == "NONCE", "nonce should be passed to token"
  end

  private

  def setup_application(*, **)
    rodauth do
      oauth_jwt_keys("RS256" => OpenSSL::PKey::RSA.generate(2048))
    end
    super
    header "Accept", "application/json"
  end
end
