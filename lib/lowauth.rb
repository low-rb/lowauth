# frozen_string_literal: true

require 'sequel'
require 'uri'

require_relative 'version'
require_relative 'lowauth/auth_event'
require_relative 'lowauth/passwords'
require_relative 'lowauth/sessions'
require_relative 'lowauth/password_links'
require_relative 'lowauth/login_limit'
require_relative 'lowauth/guard'
require_relative 'lowauth/node_helpers'

# Logins for Raindeer: passwords, sessions in a database table and a cookie, and guards on nodes.
module LowAuth
  class ConfigError < StandardError; end

  class << self
    # The Sequel database with the users and sessions tables.
    attr_writer :database
    # The users table, and the columns a user can log in with, like username or email.
    attr_accessor :users_table, :login_columns
    # Checks a password against a user's old hash, from a site the users came from, until they log in and it's rehashed.
    attr_accessor :legacy_password
    # Whether a user may log in at all, like when they aren't blocked.
    attr_accessor :can_login
    # Each role a node can require, and how to tell if a user has it: { admin: ->(user) { user[:role] == 'admin' } }.
    attr_accessor :roles
    attr_accessor :cookie_name, :session_days, :secure_cookies
    # The fewest characters a new password can have.
    attr_accessor :password_length
    # Where a logged out visitor reading a guarded page is sent to log in, like '/login', or nil for a 404.
    attr_accessor :login_path

    def configure
      yield self
    end

    def database
      @database || raise(ConfigError, 'Set the database, e.g. LowAuth.database = DB')
    end

    def users
      database[users_table]
    end

    # The user a login belongs to, by any of the login columns, ignoring case, or nil.
    def find_user(login)
      login = login.to_s.strip
      return if login.empty?

      matches = login_columns.map { |column| { Sequel.function(:lower, column) => login.downcase } }
      users.where(Sequel.|(*matches)).first
    end

    # The logged in user of the request an event came from, or nil. A component that asks isn't cached, as what it
    # renders is for this visitor only, even one logged out. Finding them triggers an AuthEvent with :identify.
    def current_user(event)
      Antlers::ComponentCache.skip! if defined?(Antlers::ComponentCache)
      token = event.cookies[cookie_name]
      return unless token

      user = Sessions.user(token)
      AuthEvent.trigger(user:, action: :identify, request: event.request) if user
      user
    end

    def role?(user, role)
      return !user.nil? if role.nil?
      return false unless user

      check = roles.fetch(role) { raise ConfigError, "There's no #{role} role in LowAuth.roles" }
      check.call(user)
    end

    # Whether a form was sent from this site, by its Origin header, which browsers send with a form and sites can't fake.
    def same_origin?(event)
      headers = event.request.headers
      origin = Array(headers['origin']).first || Array(headers['referer']).first
      return false unless origin

      authority(URI(origin)) == Array(headers['host']).first
    rescue URI::InvalidURIError
      false
    end

    private

    # A URI's host, and its port when it isn't the scheme's usual one, as a Host header has them.
    def authority(uri)
      return uri.host if uri.port == uri.default_port

      "#{uri.host}:#{uri.port}"
    end
  end

  self.users_table = :users
  self.login_columns = %i[username email]
  self.legacy_password = nil
  self.can_login = ->(_user) { true }
  self.roles = {}
  self.cookie_name = 'session'
  self.session_days = 30
  self.secure_cookies = true
  self.password_length = 8
end
