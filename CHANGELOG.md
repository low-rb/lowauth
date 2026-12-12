# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Removed

- `LowAuth.same_origin?` and the Origin check `allows` added to actions that change things. Raindeer's `CrossOriginProtection` checks every form before any node sees it so `allows` only decides who may call a node's actions

## 0.4.0

### Changed

- `LowAuth::LoginLimit` takes the visitor's address as `ip:` and limits each name from an address and each address across names. It no longer limits a name on its own so nobody can lock another user out
- `LowAuth::LoginLimit` forgets keys with no recent failures so its table doesn't grow with every name tried

## 0.3.2

### Added

- `LowAuth::AuthEvent` is triggered with `:login`, `:logout` and `:identify` so an app can observe users logging in, logging out and being found by their session

## 0.3.1

### Changed

- `current_user` stops any component rendering now from being cached, as what it renders is for one visitor.

## 0.3.0

### Changed

- `requires` is now `allows`: `allows :admin` is short for `allows { |user| LowAuth.role?(user, :admin) }`, and `allows` alone lets in any logged in user. `requires` is removed
- `config.login_path` sends a logged out visitor to log in with the page they opened as `?origin=`, where it was `?redirect=`

## 0.2.1

### Added

- `allows { |user| ... }` guards a node with any rule, which is also the node's `allowed?(user)`. `requires :admin` is short for `allows { |user| LowAuth.role?(user, :admin) }`
- `config.login_path` sends a logged out visitor reading a guarded page to log in, with the page as `?redirect=`, where they got a 404

## 0.2.0

### Added

- `PasswordLinks` for emailed links that set a password, to reset one or choose one when invited. They keep only each token's SHA-256, work once and expire
- `LowAuth.find_user(login)`, and `config.password_length` with `Passwords.long_enough?`

## 0.1.0

### Added

- Argon2 passwords, with old hashes from another site rehashed when their users log in
- Sessions in a `sessions` table, with only a SHA-256 of each cookie's token
- `requires :role` to guard a node's actions, and same-origin checks on forms
- `login`, `logout` and `current_user` for nodes
- `LoginLimit` to stop password guessing
