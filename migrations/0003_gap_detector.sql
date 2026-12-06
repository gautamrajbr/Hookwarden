-- Gap detector (M4): rolling re-check passes over the lookback window, and webhook-health signals.
alter table psp_sweep_state
  add column pass_started_at          timestamptz,
  add column last_pass_completed_at   timestamptz,
  add column requests_last_run        integer not null default 0,
  add column expected_recent          integer,
  add column missing_recent           integer,
  add column webhooks_suspected_since timestamptz;

create index gap_findings_natural_key_open on gap_findings (natural_key) where status = 'open';
