# frozen_string_literal: true

RSpec.describe LowAuth::LoginLimit do
  before do
    described_class.instance_variable_get(:@failures).clear
  end

  it 'allows logins until there have been 10 failures for a name from an address' do
    9.times { described_class.failed('LeadDog', ip: '203.0.113.7') }
    expect(described_class.allowed?('LeadDog', ip: '203.0.113.7')).to be(true)

    described_class.failed('LeadDog', ip: '203.0.113.7')
    expect(described_class.allowed?('LeadDog', ip: '203.0.113.7')).to be(false)
  end

  it "doesn't lock a name out for other addresses" do
    10.times { described_class.failed('LeadDog', ip: '203.0.113.7') }

    expect(described_class.allowed?('LeadDog', ip: '198.51.100.2')).to be(true)
  end

  it 'stops an address after 50 failures across names' do
    50.times { |n| described_class.failed("dog#{n}", ip: '203.0.113.7') }

    expect(described_class.allowed?('LeadDog', ip: '203.0.113.7')).to be(false)
  end

  it "keeps the address's failures when a name logs in" do
    50.times { described_class.failed('LeadDog', ip: '203.0.113.7') }
    described_class.clear('LeadDog', ip: '203.0.113.7')

    expect(described_class.allowed?('LeadDog', ip: '203.0.113.7')).to be(false)
  end

  it 'forgets failures after 15 minutes and drops their keys' do
    10.times { described_class.failed('LeadDog', ip: '203.0.113.7') }
    allow(Time).to receive(:now).and_return(Time.now + (16 * 60))

    expect(described_class.allowed?('LeadDog', ip: '203.0.113.7')).to be(true)
    expect(described_class.instance_variable_get(:@failures)).to be_empty
  end
end
