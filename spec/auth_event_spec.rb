# frozen_string_literal: true

# Keeps each AuthEvent's action and user as an app observing it would.
class AuthEventRecorder
  include Observers

  observe LowAuth::AuthEvent

  class << self
    def events
      @events ||= []
    end

    def login(event:)
      events << [:login, event.user[:id]]
    end

    def logout(event:)
      events << [:logout, event.user[:id]]
    end

    def identify(event:)
      events << [:identify, event.user[:id]]
    end
  end
end

RSpec.describe LowAuth::AuthEvent do
  let(:node) { LowAuthSpec::SessionNode.new }
  let(:user_id) { LowAuth.users.insert(username: 'LeadDog') }

  before { AuthEventRecorder.events.clear }

  it 'is triggered with :login when a user logs in' do
    node.login({ id: user_id }, event: LowAuthSpec::Event.from)

    expect(AuthEventRecorder.events).to eq([[:login, user_id]])
  end

  it 'is triggered with :identify when a session finds its user' do
    token = LowAuth::Sessions.create(user_id:)
    LowAuth.current_user(LowAuthSpec::Event.from(cookies: { 'session' => token }))

    expect(AuthEventRecorder.events).to eq([[:identify, user_id]])
  end

  it 'is triggered with :logout when a user logs out' do
    token = LowAuth::Sessions.create(user_id:)
    node.logout(event: LowAuthSpec::Event.from(cookies: { 'session' => token }))

    expect(AuthEventRecorder.events).to eq([[:logout, user_id]])
  end

  it "isn't triggered for a session that's gone" do
    LowAuth.current_user(LowAuthSpec::Event.from(cookies: { 'session' => 'gone' }))
    node.logout(event: LowAuthSpec::Event.from(cookies: { 'session' => 'gone' }))

    expect(AuthEventRecorder.events).to be_empty
  end
end
