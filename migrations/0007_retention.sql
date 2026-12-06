-- Retention (M8): indexes so batched purges stay cheap as tables grow. Deleting events cascades to
-- delivery_jobs/attempts and sets referencing foreign keys to null; those need an index each.
create index gap_findings_recovered_event on gap_findings (recovered_event_id)
  where recovered_event_id is not null;
create index gap_findings_resolved on gap_findings (resolved_at) where status <> 'open';
create index remediations_job on remediations (job_id) where job_id is not null;
create index flow_instances_finished on flow_instances (coalesce(completed_at, closes_at))
  where state <> 'active';
create index checkpoints_reported on checkpoints (reported_at);
create index alerts_resolved on alerts (resolved_at) where resolved_at is not null;
