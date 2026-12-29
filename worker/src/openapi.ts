/**
 * OpenAPI 3.1.0 specification for the Colophon v1 HTTP API.
 */

import {
  MAX_ENVELOPE_BYTES,
  MAX_RELATIONS,
  MAX_SUBJECTS,
  SSHSIG_NAMESPACE,
  SUPPORTED_ALGORITHMS,
} from './dsse.ts';

export const OPENAPI_SPEC = {
  openapi: '3.1.0',
  info: {
    title: 'Colophon API',
    version: '1.0.0',
    description:
      'Lookup-only cryptographic provenance store for DSSE + in-toto Statement v1 attestations.',
  },
  servers: [{ url: 'https://colophon.m-a8f.workers.dev' }],
  paths: {
    '/api/v1/info': {
      get: {
        summary: 'Service capabilities and accepted signature algorithms',
        responses: {
          '200': {
            description: 'Service metadata',
            content: {
              'application/json': {
                example: {
                  service: 'colophon',
                  version: 1,
                  namespace: SSHSIG_NAMESPACE,
                  algorithms: SUPPORTED_ALGORITHMS,
                },
              },
            },
          },
        },
      },
    },
    '/api/v1/log/entries': {
      post: {
        summary: 'Submit one or more signed DSSE envelopes (max 100 per request)',
        description: `Verifies single-signature DSSE envelopes (max ${MAX_ENVELOPE_BYTES} bytes, ${MAX_SUBJECTS} subjects, ${MAX_RELATIONS} relations), archives raw JSON to R2, and indexes subject digests.`,
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                oneOf: [
                  { $ref: '#/components/schemas/DsseEnvelope' },
                  {
                    type: 'object',
                    required: ['entries'],
                    properties: {
                      entries: {
                        type: 'array',
                        maxItems: 100,
                        items: { $ref: '#/components/schemas/DsseEnvelope' },
                      },
                    },
                  },
                ],
              },
            },
          },
        },
        responses: {
          '200': {
            description: 'Accepted entry IDs',
            content: {
              'application/json': {
                example: { ok: true, accepted: ['d370e000ec39...'], rejected: [] },
              },
            },
          },
          '400': { description: 'Validation or signature failure' },
        },
      },
    },
    '/api/v1/log/entries/{id}': {
      get: {
        summary: 'Fetch an immutable DSSE entry by 64-hex ID or 12+ hex prefix',
        parameters: [
          {
            name: 'id',
            in: 'path',
            required: true,
            schema: { type: 'string', pattern: '^[0-9a-f]{12,64}$' },
          },
        ],
        responses: {
          '200': {
            description: 'Log entry',
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/LogEntry' },
              },
            },
          },
          '400': { description: 'Invalid entry ID format' },
          '404': { description: 'Entry not found' },
          '409': { description: 'Ambiguous prefix; provide more hex characters' },
        },
      },
    },
    '/api/v1/index/retrieve': {
      post: {
        summary: 'Exact-match lookup by subject digests or session ID',
        description:
          'Direct matches only (no server-side relation traversal). Supply non-empty hashes[] (up to 100 64-hex digests) or a session ID (>= 8 chars, no SQL wildcards).',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                oneOf: [
                  {
                    type: 'object',
                    required: ['hashes'],
                    properties: {
                      hashes: {
                        type: 'array',
                        minItems: 1,
                        maxItems: 100,
                        items: { type: 'string', pattern: '^[0-9a-f]{64}$' },
                      },
                    },
                  },
                  {
                    type: 'object',
                    required: ['session'],
                    properties: {
                      session: { type: 'string', minLength: 8 },
                      limit: { type: 'integer', minimum: 1, maximum: 200, default: 50 },
                    },
                  },
                ],
              },
            },
          },
        },
        responses: {
          '200': { description: 'Matching log entries' },
          '400': { description: 'Missing or invalid query selector' },
        },
      },
    },
  },
  components: {
    schemas: {
      DsseSignature: {
        type: 'object',
        required: ['keyid', 'sig'],
        properties: {
          keyid: { type: 'string' },
          sig: { type: 'string', description: 'Base64-encoded signature bytes' },
        },
      },
      DsseEnvelope: {
        type: 'object',
        required: ['payloadType', 'payload', 'signatures'],
        properties: {
          payloadType: { const: 'application/vnd.in-toto+json' },
          payload: { type: 'string', description: 'Base64-encoded in-toto Statement v1 JSON' },
          signatures: {
            type: 'array',
            minItems: 1,
            maxItems: 1,
            items: { $ref: '#/components/schemas/DsseSignature' },
          },
        },
      },
      LogEntry: {
        type: 'object',
        required: ['id', 'envelope', 'ingestedAt'],
        properties: {
          id: { type: 'string', pattern: '^[0-9a-f]{64}$' },
          envelope: { $ref: '#/components/schemas/DsseEnvelope' },
          ingestedAt: { type: 'string', format: 'date-time' },
        },
      },
    },
  },
};
