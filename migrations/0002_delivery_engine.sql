-- Delivery engine additions (M2).
-- Circuit breaker cooldown grows (doubles) on each failed half-open probe, reset on success.
alter table destinations
  add column circuit_cooldown_ms integer not null default 60000 check (circuit_cooldown_ms >= 1000);

-- Admin-approved replays to private/loopback URLs (e.g. http://localhost:3000 while debugging).
alter table delivery_jobs
  add column allow_private_network boolean not null default false;

create index delivery_jobs_destination_due on delivery_jobs (destination_id, next_attempt_at)
  where state in ('pending','retrying');
