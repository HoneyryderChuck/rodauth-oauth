# frozen_string_literal: true

require "capybara/minitest"

DB = begin
  db = if ENV.key?("DATABASE_URL")
         if RUBY_ENGINE == "jruby"
           # All of this magic is because the DATABASE_URL are the kind of random URIS parsed
           # by Rails, but it's incompatible with sequel, which follows the standards of JDBC.
           #
           # for this reason, sequel is initiated by parsing out the correct URI from the env var.
           if ENV["DATABASE_URL"].match(/sqlite3(.*)/)
             # AR: sqlite3::memory:
             # Sequel: jdbc:sqlite::memory:
             # can't test jruby sqlite in parallel mode
             # https://stackoverflow.com/questions/10707434/sqlite-in-a-multithreaded-java-application
             ENV.delete("PARALLEL")
             Sequel.connect("jdbc:sqlite#{Regexp.last_match(1)}")
           elsif ENV["DATABASE_URL"].match(/mysql(.*)/)
             # AR: mysql://user:pass@host/db
             # Sequel: jdbc:mysql://user:pass@host/db
             Sequel.connect("jdbc:mysql#{Regexp.last_match(1)}")
           elsif !ENV["DATABASE_URL"].start_with?("jdbc")
             # AR: postgresql://user:pass@host/db
             # Sequel: jdbc:postgresql://host/db?user=user&password=pass
             uri = URI.parse(ENV["DATABASE_URL"])
             uri.query = "user=#{uri.user}&password=#{uri.password}"
             uri.user = nil
             uri.password = nil
             Sequel.connect("jdbc:#{uri}")
           else
             Sequel.connect(ENV["DATABASE_URL"], pool_timeout: 40)
           end
         elsif ENV["DATABASE_URL"].match(/sqlite3(.*)/)
           Sequel.connect("sqlite#{Regexp.last_match(1)}", pool_timeout: 40)
         else
           Sequel.connect(ENV["DATABASE_URL"], pool_timeout: 40)
         end
       else
         Sequel.sqlite(pool_timeout: 40)
       end
  # seeing weird pool timeout errors from sequel, only in CI
  ENV.delete("PARALLEL") if RUBY_ENGINE == "truffleruby"

  db.loggers << Logger.new($stderr) if ENV.key?("RODAUTH_DEBUG")
  Sequel.extension :migration
  require "rodauth/migrations"
  # Due to rails test having to mutate the Rodauth::Rails::App singleton, and being the rails
  # application a singleton itself, it's impossible to guarantee thread safety when running the
  # tests in parallel. Hence, there are no parallel tests when rails is around.
  #
  # also, migrations are run with the roda ar connection object.
  #
  #
  if defined?(Rails)
    ENV.delete("PARALLEL")
  else
    Sequel::Migrator.run(db, "test/migrate")
  end
  db
end

class Base < Roda
end
Base.opts[:check_dynamic_arity] = Base.opts[:check_arity] = :warn
Base.plugin :flash
Base.plugin :render, views: "test/views", layout_opts: { path: "test/views/layout.erb" }
Base.plugin(:not_found) { view inline: "#{request.path_info}: Route not found" }
Base.plugin :common_logger if ENV.key?("RODAUTH_DEBUG")

require "roda/session_middleware"
Base.opts[:sessions_convert_symbols] = true
Base.use RodaSessionMiddleware, secret: SecureRandom.random_bytes(64), key: "rack.session"

class RodaIntegration < Minitest::Test
  include OAuthHelpers
  include Minitest::Hooks
  include Capybara::DSL
  include Capybara::Minitest::Assertions

  private

  def rodauth(&block)
    (@rodauth_blocks ||= []) << block
  end

  def rodauth_opts(type = {})
    opts = type.is_a?(Hash) ? type : {}
    opts[:csrf] = :route_csrf
    opts
  end

  def roda(type = nil, &)
    jwt_only = type == :jwt

    app = Class.new(Base)
    app.opts[:unsupported_block_result] = :raise
    app.opts[:unsupported_matcher] = :raise
    app.opts[:verbatim_string_matcher] = true
    rodauth_blocks = @rodauth_blocks
    opts = rodauth_opts(type)

    if (opts[:json] = jwt_only || type == :json ? :only : true)
      app.plugin :json_parser, content_type_regexp: %r{\Aapplication/(?:vnd\.api\+)?json\b}i
    end

    app.plugin(:rodauth, opts) do
      enable :i18n
      account_password_hash_column :ph
      rodauth_blocks.reverse_each do |rodauth_block|
        instance_exec(&rodauth_block)
      end
    end
    app.route(&)
    app.precompile_rodauth_templates unless @no_precompile
    self.app = app
  end

  def oauth_feature
    :oauth_authorization_code_grant
  end

  def default_grant_type
    "authorization_code"
  end

  def setup_application(*features, json: false)
    features = Array(oauth_feature) + features
    scopes = test_scopes
    secret = secret_code
    rodauth do
      db DB
      enable :login, :logout, :http_basic_auth, *features
      title_instance_variable :@page_title
      login_return_to_requested_location? true
      oauth_application_scopes scopes
      oauth_grants_token_hash_column nil
      oauth_grants_refresh_token_hash_column nil
      hmac_secret secret
      domain "www.example.com"
      already_logged_in { redirect "/" }
    end
    roda(json ? :json : nil) do |r|
      ::I18n.locale = :en
      r.rodauth

      r.on "callback" do
        "Callback"
      end

      r.root do
        view inline: flash["error"] || flash["notice"] || "Unauthorized"
      end

      yield(rodauth) if block_given?
      rodauth.require_oauth_authorization(*scopes)

      r.on "private", method: %i[get post] do
        response["x-oauth-subject"] = rodauth.oauth_token_subject
        if (current_account = rodauth.current_oauth_account)
          response["x-oauth-current-account"] = current_account[:id]
        end
        if (current_application = rodauth.current_oauth_application)
          response["x-oauth-current-application"] = current_application[:client_id]
        end
        view inline: flash["error"] || flash["notice"] || "Authorized"
      end
    end
  end

  def login(opts = {})
    unless opts[:visit] == false
      if !page.html.empty? && page.has_content?("nav")
        click_link("Login")
      else
        visit("/login")
      end
    end
    fill_in "Login", with: opts.fetch(:login, "foo@example.com")
    fill_in "Password", with: opts.fetch(:pass, "0123456789")
    click_button "Login"
  end

  def logout
    click_link("Logout")
    click_on "Logout"
  end

  def set_authorization_header(grant = oauth_grant_with_token)
    header "Authorization", "Bearer #{grant[:token]}"
  end

  def around
    db.transaction(rollback: :always) do
      hash = BCrypt::Password.create("0123456789", cost: BCrypt::Engine::MIN_COST)
      db[:accounts].multi_insert([
                                   { email: "foo@example.com", status_id: 2, ph: hash },
                                   { email: "bar@example.com", status_id: 2, ph: hash }
                                 ])
      db.transaction(rollback: :always, savepoint: true, auto_savepoint: true) do
        super
      end
    end
  end

  def teardown
    Capybara.reset_sessions!
    Capybara.use_default_driver
  end

  def db
    DB
  end

  def generate_hashed_token(token)
    Base64.urlsafe_encode64(Digest::SHA256.digest(token))
  end

  def verify_response(status = 200)
    assert last_response.status == status
    assert last_response.headers["Content-Type"] == "application/json"
  end

  def verify_token_common_response(data)
    assert data["token_type"] == "bearer"
    assert !data["expires_in"].nil?
    assert !data["access_token"].nil?
  end

  def verify_refresh_token_response(data, prev_grant)
    verify_token_common_response(data)
    assert data["access_token"] != prev_grant[:token]
    assert (Time.now.to_i + data["expires_in"]) > prev_grant[:expires_in].to_i
  end

  def verify_access_token_response(data, oauth_grant)
    verify_token_common_response(data)
    assert data["access_token"] == oauth_grant[:token]
    assert data["refresh_token"] == oauth_grant[:refresh_token]
  end

  def secret_code
    "SECRET" * 8
  end

  parallelize_me! if ENV.key?("PARALLEL") && ENV["PARALLEL"] == "1"
end
