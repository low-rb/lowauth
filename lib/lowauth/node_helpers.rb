# frozen_string_literal: true

module LowAuth
  # Logging in and out from a node, which sets or expires the session cookie with the node's response.
  # Each triggers an AuthEvent with :login or :logout.
  module NodeHelpers
    def current_user(event)
      LowAuth.current_user(event)
    end

    def login(user, event:)
      token = new_session_token(user, event.request.headers)
      set_cookie(LowAuth.cookie_name, token, max_age: LowAuth.session_days * 86_400, secure: LowAuth.secure_cookies)
      AuthEvent.trigger(user:, action: :login, request: event.request)
    end

    def logout(event:)
      token = event.cookies[LowAuth.cookie_name]
      user = Sessions.user(token) if token
      Sessions.destroy(token) if token
      set_cookie(LowAuth.cookie_name, '', max_age: 0, secure: LowAuth.secure_cookies)
      AuthEvent.trigger(user:, action: :logout, request: event.request) if user
    end

    private

    # A session for the user with the address and browser the request came from.
    def new_session_token(user, headers)
      Sessions.create(user_id: user[:id], ip: Array(headers['x-forwarded-for']).first,
                      user_agent: Array(headers['user-agent']).first)
    end
  end
end
