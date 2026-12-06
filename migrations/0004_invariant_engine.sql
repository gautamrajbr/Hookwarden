-- Invariant engine (M5): discovery cursor per flow, step bookkeeping, violation kinds.
create table flow_discovery_state (
  flow_name         text primary key,
  discovered_until  timestamptz not null,
  last_run_at       timestamptz,
  last_status       text,
  last_error        text,
  anchors_last_run  integer not null default 0
);

alter table step_states
  add column error_count   integer not null default 0,
  add column last_outcome  text,
  add column last_detail   text;

alter table flow_instances
  add column last_checked_at timestamptz,
  add column check_count     integer not null default 0;

alter table violations
  add column kind   text not null default 'violated' check (kind in ('violated','manual_check')),
  add column detail text;

create index violations_open on violations (opened_at desc) where closed_at is null;
create index flow_instances_flow on flow_instances (flow_id, started_at desc);
