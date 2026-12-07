-- Operator accounts for the UI: username + password (scrypt). API tokens stay for machines and the CLI.
create table users (
  id               uuid primary key,
  username         text not null,
  password_hash    text not null,              -- scrypt$N$r$p$salt$hash; never the password
  role             text not null check (role in ('viewer','operator','admin')),
  created_by       text not null,
  created_at       timestamptz not null default now(),
  password_changed_at timestamptz not null default now(),
  session_version  integer not null default 1, -- bumped on password change/disable: old sessions die
  failed_attempts  integer not null default 0,
  locked_until     timestamptz,
  last_login_at    timestamptz,
  disabled_at      timestamptz
);

create unique index users_username_lower on users (lower(username));
