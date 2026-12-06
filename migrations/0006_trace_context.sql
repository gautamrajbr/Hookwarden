-- Observability (M7): W3C traceparent of the ingest span, so delivery spans continue the same trace
-- across the durable queue.
alter table events add column traceparent text;
