import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z, ZodError, type ZodType } from 'zod';
import { EndpointValidationError } from '../endpoints/repo.ts';
import type { Actor } from '../ops/audit.ts';
import { OpsError } from '../ops/errors.ts';
import { FlowValidationError } from '../flows/schema.ts';
import { authenticate, roleAllows, type AuthContext, type Role } from './auth.ts';

export type AuthedActor = Actor & { via: 'token' | 'session'; tokenId: string };

type Method = 'GET' | 'POST' | 'PATCH' | 'DELETE';

const empty = z.object({});
type Empty = typeof empty;

export interface RouteSpec<
  P extends ZodType = Empty,
  Q extends ZodType = Empty,
  B extends ZodType = Empty,
> {
  method: Method;
  url: string;
  role: Role;
  summary: string;
  tag: string;
  params?: P;
  query?: Q;
  body?: B;
  /** HTTP status on success (default 200; 204 when the handler returns undefined). */
  status?: number;
  handler: (ctx: {
    params: z.infer<P>;
    query: z.infer<Q>;
    body: z.infer<B>;
    actor: AuthedActor;
    req: FastifyRequest;
    reply: FastifyReply;
  }) => unknown;
}

// Existential type for the registry (each spec has its own P/Q/B).
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnySpec = RouteSpec<any, any, any>;

export function route<
  P extends ZodType = Empty,
  Q extends ZodType = Empty,
  B extends ZodType = Empty,
>(spec: RouteSpec<P, Q, B>): RouteSpec<P, Q, B> {
  return spec;
}

/** RFC 9457 problem details. */
export function problem(
  reply: FastifyReply,
  status: number,
  code: string,
  detail: string,
  extra: Record<string, unknown> = {},
) {
  return reply
    .code(status)
    .type('application/problem+json')
    .send({ type: 'about:blank', title: titleFor(status), status, code, detail, ...extra });
}

function titleFor(status: number): string {
  return (
    {
      400: 'Bad Request',
      401: 'Unauthorized',
      403: 'Forbidden',
      404: 'Not Found',
      409: 'Conflict',
      429: 'Too Many Requests',
      503: 'Service Unavailable',
    }[status] ?? 'Internal Server Error'
  );
}

const schemaOf = (s: unknown): ZodType => (s ?? empty) as ZodType;

export function registerRoutes(
  app: FastifyInstance,
  prefix: string,
  specs: AnySpec[],
  auth: AuthContext,
): void {
  app.setErrorHandler((err: Error & { statusCode?: number; code?: string }, req, reply) => {
    if (err instanceof OpsError) return problem(reply, err.status, err.code, err.message);
    if (err instanceof ZodError) {
      return problem(reply, 400, 'validation_error', 'request validation failed', {
        issues: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
      });
    }
    if (err instanceof FlowValidationError) {
      return problem(reply, 400, 'invalid_flow', err.message, { issues: err.issues });
    }
    if (err instanceof EndpointValidationError)
      return problem(reply, 400, 'validation_error', err.message);
    if ((err as { code?: string }).code === '23505')
      return problem(reply, 409, 'conflict', 'already exists');
    if (err.statusCode && err.statusCode < 500)
      return problem(reply, err.statusCode, err.code ?? 'bad_request', err.message);
    req.log.error({ err }, 'operator API error');
    return problem(reply, 500, 'internal_error', 'internal error');
  });

  for (const spec of specs) {
    app.route({
      method: spec.method,
      url: `${prefix}${spec.url}`,
      handler: async (req, reply) => {
        const actor = await authenticate(req, auth);
        if (!actor)
          return problem(reply, 401, 'unauthenticated', 'missing or invalid bearer token');
        if (!roleAllows(actor.role, spec.role)) {
          return problem(
            reply,
            403,
            'forbidden',
            `requires role ${spec.role} (you are ${actor.role})`,
          );
        }
        const params: unknown = schemaOf(spec.params).parse(req.params ?? {});
        const query: unknown = schemaOf(spec.query).parse(req.query ?? {});
        const body: unknown = schemaOf(spec.body).parse(req.body ?? {});
        const result: unknown = await spec.handler({ params, query, body, actor, req, reply });
        if (reply.sent) return reply;
        if (result === undefined) return reply.code(spec.status ?? 204).send();
        return reply.code(spec.status ?? 200).send(result);
      },
    });
  }
}

/** OpenAPI 3.1 document generated from the same zod schemas used for validation. */
export function buildOpenApi(
  prefix: string,
  specs: AnySpec[],
  info: { title: string; version: string },
): unknown {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const s of specs) {
    const path = `${prefix}${s.url}`.replace(/:([A-Za-z_]+)/g, '{$1}');
    const parameters: unknown[] = [];
    for (const [where, schema] of [
      ['path', s.params],
      ['query', s.query],
    ] as const) {
      if (!schema) continue;
      const js = z.toJSONSchema(schema, { io: 'input', unrepresentable: 'any' }) as {
        properties?: Record<string, unknown>;
        required?: string[];
      };
      for (const [name, prop] of Object.entries(js.properties ?? {})) {
        parameters.push({
          name,
          in: where,
          required: where === 'path' || (js.required ?? []).includes(name),
          schema: prop,
        });
      }
    }
    const op: Record<string, unknown> = {
      summary: s.summary,
      tags: [s.tag],
      security: [{ bearer: [] }],
      'x-required-role': s.role,
      parameters,
      responses: {
        [String(s.status ?? 200)]: { description: 'OK' },
        '401': { description: 'Unauthenticated' },
        '403': { description: 'Insufficient role' },
      },
    };
    if (s.body) {
      op.requestBody = {
        required: true,
        content: {
          'application/json': {
            schema: z.toJSONSchema(s.body, { io: 'input', unrepresentable: 'any' }),
          },
        },
      };
    }
    paths[path] = { ...paths[path], [s.method.toLowerCase()]: op };
  }
  return {
    openapi: '3.1.0',
    info,
    components: {
      securitySchemes: { bearer: { type: 'http', scheme: 'bearer', bearerFormat: 'hw_…' } },
    },
    paths,
  };
}
