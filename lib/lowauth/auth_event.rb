# frozen_string_literal: true

require 'lowevent'

module LowAuth
  # A user logging in or out or being known by their session on a request. Observe it to keep track of them.
  # Its action is :login or :logout or :identify which current_user triggers when a session finds its user.
  class AuthEvent < LowEvent
    attr_reader :user, :request

    def initialize(user:, action:, request: nil)
      super(key: AuthEvent, action:)

      @user = user
      @request = request
    end
  end
end
