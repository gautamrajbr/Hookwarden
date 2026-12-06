import {
  context,
  propagation,
  ROOT_CONTEXT,
  SpanStatusCode,
  trace,
  type Attributes,
  type Context,
  type Span,
} from '@opentelemetry/api';
import type { Logger } from './logger.ts';

/**
 * OpenTelemetry tracing. The API is always used; it is a no-op until `initTracing` registers an
 * SDK, which only happens when OTEL_EXPORTER_OTLP_ENDPOINT is set (so tests and small installs pay
 * nothing). Traces cross the durable queue: ingest stores the W3C `traceparent` on the event, and
 * the delivery span continues that trace and forwards `traceparent` to the destination.
 */
export const tracer = trace.getTracer('hookwarden', '0.1.0');

export async function initTracing(opts: {
  endpoint: string | undefined;
  serviceName: string;
  logger: Logger;
}): Promise<() => Promise<void>> {
  if (!opts.endpoint) return () => Promise.resolve();
  const [
    { NodeTracerProvider, BatchSpanProcessor },
    { OTLPTraceExporter },
    { resourceFromAttributes },
  ] = await Promise.all([
    import('@opentelemetry/sdk-trace-node'),
    import('@opentelemetry/exporter-trace-otlp-http'),
    import('@opentelemetry/resources'),
  ]);
  const url = `${opts.endpoint.replace(/\/+$/, '')}/v1/traces`;
  const provider = new NodeTracerProvider({
    resource: resourceFromAttributes({ 'service.name': opts.serviceName }),
    spanProcessors: [new BatchSpanProcessor(new OTLPTraceExporter({ url }))],
  });
  provider.register(); // also installs the W3C trace-context propagator
  opts.logger.info({ url }, 'OpenTelemetry tracing enabled');
  return () => provider.shutdown();
}

/** Run `fn` inside a span; records exceptions and ends the span. */
export async function withSpan<T>(
  name: string,
  attributes: Attributes,
  fn: (span: Span) => Promise<T>,
  parent: Context = context.active(),
): Promise<T> {
  const span = tracer.startSpan(name, { attributes }, parent);
  try {
    return await context.with(trace.setSpan(parent, span), () => fn(span));
  } catch (err) {
    span.recordException(err as Error);
    span.setStatus({ code: SpanStatusCode.ERROR, message: (err as Error).message });
    throw err;
  } finally {
    span.end();
  }
}

/** Context from incoming headers (e.g. a provider that sends traceparent). */
export function extractContext(headers: Record<string, string | string[] | undefined>): Context {
  return propagation.extract(ROOT_CONTEXT, headers, {
    keys: (c) => Object.keys(c),
    get: (c, k) => {
      const v = c[k.toLowerCase()];
      return Array.isArray(v) ? v[0] : v;
    },
  });
}

/** W3C traceparent of the active span, or null when tracing is off. */
export function currentTraceparent(ctx: Context = context.active()): string | null {
  const carrier: Record<string, string> = {};
  propagation.inject(ctx, carrier);
  return carrier.traceparent ?? null;
}

/** Context continuing a stored traceparent. */
export function contextFromTraceparent(traceparent: string | null): Context {
  if (!traceparent) return ROOT_CONTEXT;
  return propagation.extract(ROOT_CONTEXT, { traceparent });
}
