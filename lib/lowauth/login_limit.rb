# frozen_string_literal: true

module LowAuth
  # Stops guessing passwords from an address: 10 failed logins for one name or 50 for any names in 15 minutes and it
  # waits. A name alone isn't limited so nobody can lock another user out by failing as them.
  # It's kept in memory, so it's per process and starts again when the server does.
  module LoginLimit
    ATTEMPTS = 10
    ADDRESS_ATTEMPTS = 50
    WINDOW = 15 * 60

    @failures = {}
    @mutex = Mutex.new

    class << self
      def allowed?(login, ip:)
        @mutex.synchronize do
          recent("#{ip} #{login}").size < ATTEMPTS && recent(ip.to_s).size < ADDRESS_ATTEMPTS
        end
      end

      def failed(login, ip:)
        now = Time.now
        @mutex.synchronize do
          (@failures["#{ip} #{login}"] ||= []) << now
          (@failures[ip.to_s] ||= []) << now
        end
      end

      # Forgets a name's failures from an address once it logs in, but not the address's for other names.
      def clear(login, ip:)
        @mutex.synchronize { @failures.delete("#{ip} #{login}") }
      end

      private

      # A key's failures in the window, forgetting the key when it has none so the table doesn't grow.
      def recent(key)
        times = @failures.delete(key).to_a.select { |time| time > Time.now - WINDOW }
        @failures[key] = times if times.any?
        times
      end
    end
  end
end
