-- Alerts and remediations (M6). Both are delivered by the normal delivery engine (retries, SSRF
-- guard, attempt log, DLQ), as internal events on a system endpoint that never accepts ingest.

insert into endpoints (id, slug, name, provider, status, dedupe_strategy)
values ('00000000-0000-7000-8000-000000000001', 'hookwarden-system', 'Hookwarden (alerts, remediations)',
        'none', 'disabled', 'provider')
on conflict (id) do nothing;

create table alert_channels (
  id              uuid primary key,
  name            text not null unique check (name ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  kind            text not null check (kind in ('slack','webhook')),
  destination_id  uuid not null references destinations(id) on delete cascade,
  min_severity    text not null default 'warning' check (min_severity in ('info','warning','critical')),
  enabled         boolean not null default true,
  created_at      timestamptz not null default now()
);

create table alerts (
  id            uuid primary key,
  dedupe_key    text not null,
  type          text not null check (type in ('violation_opened','gap_detected','webhooks_likely_disabled',
                                              'dlq_entry','probe_unhealthy','test')),
  severity      text not null check (severity in ('info','warning','critical')),
  title         text not null,
  detail        text not null,
  link          text,
  opened_at     timestamptz not null default now(),
  resolved_at   timestamptz,
  last_sent_at  timestamptz,
  sent_count    integer not null default 0
);
create unique index alerts_one_open on alerts (dedupe_key) where resolved_at is null;
create index alerts_recent on alerts (opened_at desc);

alter table remediations
  add column rejected_by   text,
  add column decided_at    timestamptz,
  add column note          text;
create index remediations_violation on remediations (violation_id);
