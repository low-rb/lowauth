# LowAuth

Logins for [Raindeer](https://github.com/raindeer-rb/raindeer). LowAuth hashes passwords with Argon2 and keeps sessions in a database table. It guards nodes so only users with a role can call them.

## Setup

LowAuth uses a Sequel database with a `users` table and a `sessions` table:

```ruby
create_table(:sessions) do
  primary_key :id
  String :token_digest, null: false, unique: true
  foreign_key :user_id, :users, null: false, on_delete: :cascade
  String :ip
  String :user_agent, text: true
  DateTime :created_at, null: false
  DateTime :expires_at, null: false
end

alter_table(:users) { add_column :password_hash, String }
```

Configure it when your app boots, and give your nodes its guard and helpers:

```ruby
require 'lowauth'

LowAuth.configure do |config|
  config.database = DB
  config.login_columns = %i[username email]
  config.roles = { admin: ->(user) { user[:role] == 'admin' } }
  config.can_login = ->(user) { !user[:blocked] }
end

LowNode.extend(LowAuth::Guard)
LowNode.include(LowAuth::NodeHelpers)
```

## Logging in

```ruby
class LoginNode < LowNode
  observe '/login'

  def receive(event:)
    return unless LowAuth.same_origin?(event)

    form = event.body
    user = LowAuth::Passwords.authenticate(form[:login], form[:password])
    return LoginFailedNode.render(event:) unless user

    login(user, event:)
    redirect('/')
  end
end
```

`login` makes a session and sets its cookie. `logout(event:)` ends it, and `current_user(event)` is the user who's logged in, or nil.

The cookie holds a random token and the `sessions` table holds only its SHA-256, so a leaked table can't log anyone in. Sessions last 30 days, which `config.session_days` changes.

## Events

LowAuth triggers a `LowAuth::AuthEvent` with the user and the request. Its action is `:login` when `login` logs them in and `:logout` when `logout` logs them out. It's `:identify` each time `current_user` finds the user a session belongs to. Observe it with [Observers](https://github.com/raindeer-rb/observers) to keep track of users, like when they last logged in:

```ruby
class UserActivity
  include Observers

  observe LowAuth::AuthEvent

  def self.login(event:)
    DB[:users].where(id: event.user[:id]).update(last_login_at: Time.now)
  end
end
```

An observer only gets the actions it has methods for.

## Setting a password

Members who forgot their password, or were invited, set one with a link the app emails them. Links need a `password_links` table:

```ruby
create_table(:password_links) do
  primary_key :id
  String :token_digest, null: false, unique: true
  foreign_key :user_id, :users, null: false, on_delete: :cascade
  DateTime :created_at, null: false
  DateTime :expires_at, null: false
end
```

`PasswordLinks.request(login)` gives the user with that username or email and a new link's token. It gives nil when there's no such user, they can't log in or they asked in the last five minutes. So say the same thing either way, and don't tell anyone whether an account exists:

```ruby
user, token = LowAuth::PasswordLinks.request(form[:login])
PasswordEmail.send(user, "https://example.com/password/#{token}") if user
```

`PasswordLinks.user(token)` is the user a link is for, while it works. `PasswordLinks.use(token, password)` sets their password and logs them out everywhere else. It returns the user, or nil when the link doesn't work or the password is shorter than `config.password_length`, which is 8.

A link lasts an hour and works once, and a new one replaces any the user had. `PasswordLinks.create(user_id:, hours: 7 * 24)` makes a longer one, like for an invite. Like sessions, the table keeps only each token's SHA-256.

## Guards

`allows` lets only the users its block is true for call a node's actions:

```ruby
class InvitesNode < LowNode
  observe '/admin/invites'

  allows { |user| LowAuth.role?(user, :admin) }
end
```

The block gets the logged in user, or nil for a visitor. It's also the node's `allowed?(user)`, so a menu can ask whether to link to the node, like `InvitesNode.allowed?(user)`, with the same rule that guards it.

Given a role instead of a block, `allows` makes that block for you, and alone it lets in any logged in user:

```ruby
allows :admin # allows { |user| LowAuth.role?(user, :admin) }
allows        # allows { |user| LowAuth.role?(user, nil) }, which is true for any user
```

Anyone else gets nothing, so the router moves on and responds with a 404. Actions that change things, like `receive` and `post`, also need the form's Origin header to be this site.

With `config.login_path = '/login'`, a logged out visitor reading a guarded page, like `/admin`, is sent to `/login?origin=%2Fadmin` instead, so the login page can send them back to it. A logged in user without the role still gets a 404, as does a form.

## Passwords from another site

Users who came from another site can log in with their old password hashes. Tell LowAuth how to check one, and their password is rehashed with Argon2 the first time they log in:

```ruby
config.legacy_password = ->(user, password) { DrupalPassword.matches?(password, user[:drupal_password_hash]) }
```

## Guessing passwords

`LowAuth::LoginLimit` stops logins from an address after 10 failures for one name or 50 for any names in 15 minutes. A name alone isn't limited, so nobody can lock another user out:

```ruby
ip = Rain::VisitorAddress.from(event.request.headers)
return TooManyAttemptsNode.render(event:) unless LowAuth::LoginLimit.allowed?(login, ip:)

LowAuth::LoginLimit.failed(login, ip:) unless user
```

It's kept in memory, so it's per process.
