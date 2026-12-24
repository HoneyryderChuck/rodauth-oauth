# frozen_string_literal: true

source "https://rubygems.org"

# Specify your gem's dependencies in roda-oauth.gemspec
gemspec

gem "rake"

gem "bcrypt"
gem "rack_csrf"

# frameworks
gem "capybara"

gem "rack"
gem "rackup"
gem "roda", ">= 3.111.0" # includes the :content_security_policy_nonce plugin
gem "tilt"
gem "tzinfo-data"

# extension dependencies
gem "jwe"

# direct dependencies
gem "json-jwt"
gem "jwt"
gem "rodauth"
gem "sequel"

# Demo-only
gem "omniauth_openid_connect" if RUBY_VERSION >= "2.7.0"

# Tests/Debug
gem "json-schema"
gem "minitest", "~> 5.0"
gem "minitest-hooks"
gem "rack-test"
gem "webmock"

gem "rodauth-i18n", ">= 0.7.1"
gem "rotp"
gem "rqrcode"
gem "ruby-saml"
gem "saml_idp"
gem "xmlenc"

gem "rodauth-select-account", "~> 0.1.2"
gem "simplecov"

# a lot of deps are still requiring quirks mode
gem "json", "< 3.0.0"

platform :mri, :truffleruby do
  gem "argon2"
  gem "debug"
  if ENV.fetch("BUNDLE_GEMFILE", "").match(/-rails(\d+)/) &&
     Regexp.last_match(1).to_i < 72
    # rails 7.2 or higher supports sqlite3 v2.
    gem "sqlite3", "~> 1.4"
  else
    gem "sqlite3"
  end

  gem "webauthn"

  gem "mysql2"
  gem "openssl"
  gem "pg"

  group :website do
    # Docs/Website
    gem "hanna-nouveau", require: false
  end
end

platform :mri do
  gem "rbs"
  if RUBY_VERSION >= "3.4.0"
    gem "herb"
    gem "rubocop"
    gem "rubocop-performance"
  end
end

group :demo do
  # For demo
  gem "erubi"
  gem "sassc"
  gem "webrick"
end

platform :jruby do
  gem "activerecord-jdbc-adapter"
  gem "jdbc-mysql"
  gem "jdbc-postgres"
  gem "jdbc-sqlite3"
end
