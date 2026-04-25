import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { Readable } from "node:stream";
import { z } from "zod";
import { TaskState } from "@optio/shared";
import { isSsrfSafeUrl } from "../utils/ssrf.js";
import { handleSlackAction, sendSlackNotification } from "../services/slack-service.js";
import { HmacSha256Verifier } from "../services/crypto/signer.js";
import { logger } from "../logger.js";
import { ErrorResponseSchema } from "../schemas/common.js";

/** Maximum age (seconds) for a Slack request before it is rejected as replayed. */
const SLACK_MAX_AGE_SECONDS = 60 * 5;

/**
 * Verify a Slack request signature per
 * https://api.slack.com/authentication/verifying-requests-from-slack.
 *
 * Basestring: `v0:<timestamp>:<rawBody>`. Header is `v0=<hex>`. Constant-time
 * compare via HmacSha256Verifier.
 */
async function verifySlackSignature(
  rawBody: Buffer,
  timestamp: string,
  signature: string,
  secret: string,
): Promise<boolean> {
  const prefix = "v0=";
  if (!signature.startsWith(prefix)) return false;
  const sigHex = signature.slice(prefix.length);
  // Hex parsing must yield an even number of digits; reject malformed.
  if (sigHex.length === 0 || sigHex.length % 2 !== 0) return false;
  const sigBytes = Buffer.from(sigHex, "hex");
  const basestring = Buffer.concat([Buffer.from(`v0:${timestamp}:`), rawBody]);
  const verifier = new HmacSha256Verifier(secret);
  return verifier.verify(basestring, sigBytes);
}

const slackTestBodySchema = z
  .object({
    webhookUrl: z
      .string()
      .url()
      .refine(isSsrfSafeUrl, {
        message: "URL must not target private or internal addresses",
      })
      .describe("Slack incoming webhook URL (SSRF-guarded)"),
    channel: z.string().optional().describe("Optional channel override"),
  })
  .describe("Body for triggering a Slack test notification");

const SlackTestResponseSchema = z.object({
  ok: z.boolean(),
  message: z.string().optional(),
  error: z.string().optional(),
});

const SlackStatusResponseSchema = z
  .object({
    globalWebhookConfigured: z.boolean(),
  })
  .describe("Global Slack webhook configuration status");

const SlackActionResponseSchema = z
  .object({
    response_type: z.string(),
    replace_original: z.boolean().optional(),
    text: z.string(),
  })
  .describe("Slack-compatible interaction response");

export async function slackRoutes(rawApp: FastifyInstance) {
  const app = rawApp.withTypeProvider<ZodTypeProvider>();

  app.post("/api/webhooks/slack/actions", {
    schema: {
      hide: true,
      operationId: "slackWebhookActions",
      summary: "Slack interactive components receiver",
      description:
        "Inbound endpoint for Slack button clicks. Slack POSTs a form-encoded " +
        "body with a single `payload` field containing JSON. Verified via the " +
        "Slack v0 signature scheme (HMAC-SHA256 over `v0:<ts>:<rawBody>`). " +
        "Hidden from the public spec since Slack is the only caller.",
      tags: ["Repos & Integrations"],
      response: {
        200: SlackActionResponseSchema,
        400: ErrorResponseSchema,
        401: ErrorResponseSchema,
      },
    },
    preParsing: async (req, _reply, payload) => {
      const chunks: Buffer[] = [];
      for await (const chunk of payload) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array));
      }
      const rawBody = Buffer.concat(chunks);
      (req as unknown as { rawBody: Buffer }).rawBody = rawBody;
      return Readable.from(rawBody);
    },
    handler: async (req, reply) => {
      const signingSecret = process.env.SLACK_SIGNING_SECRET;
      if (!signingSecret) {
        logger.error("SLACK_SIGNING_SECRET is not set — rejecting Slack webhook");
        return reply.status(401).send({ error: "Slack signing secret not configured" });
      }

      const timestamp = req.headers["x-slack-request-timestamp"] as string | undefined;
      const signature = req.headers["x-slack-signature"] as string | undefined;
      if (!timestamp || !signature) {
        logger.warn("Slack webhook request missing signature headers");
        return reply.status(401).send({ error: "Missing Slack signature headers" });
      }

      const ts = Number(timestamp);
      if (!Number.isFinite(ts)) {
        return reply.status(401).send({ error: "Invalid Slack request timestamp" });
      }
      const ageSeconds = Math.abs(Date.now() / 1000 - ts);
      if (ageSeconds > SLACK_MAX_AGE_SECONDS) {
        logger.warn({ ageSeconds }, "Rejecting replayed Slack request");
        return reply.status(401).send({ error: "Slack request timestamp out of range" });
      }

      const rawBody =
        (req as unknown as { rawBody: Buffer | undefined }).rawBody ?? Buffer.alloc(0);
      if (!(await verifySlackSignature(rawBody, timestamp, signature, signingSecret))) {
        logger.warn("Slack signature verification failed");
        return reply.status(401).send({ error: "Invalid Slack signature" });
      }

      try {
        // Slack can send three shapes here: raw JSON string, a form-encoded
        // object with a JSON `payload` field, or plain JSON. The body type
        // is intentionally unknown — this endpoint accepts whatever Slack
        // sends and discriminates at runtime. Not a place for a Zod schema.
        const body: unknown = req.body;
        let payload: { actions?: Array<{ action_id?: string; value?: string }> };

        if (typeof body === "string") {
          payload = JSON.parse(body);
        } else if (
          typeof body === "object" &&
          body !== null &&
          "payload" in body &&
          typeof (body as Record<string, unknown>).payload === "string"
        ) {
          payload = JSON.parse((body as Record<string, unknown>).payload as string);
        } else {
          payload = body as typeof payload;
        }

        if (!payload?.actions || !Array.isArray(payload.actions)) {
          return reply.status(400).send({ error: "No actions in payload" });
        }

        const action = payload.actions[0];
        if (!action?.action_id || !action?.value) {
          return reply.status(400).send({ error: "Invalid action format" });
        }

        const result = await handleSlackAction(action.action_id, action.value);

        reply.send({
          response_type: "ephemeral",
          replace_original: false,
          text: result.text,
        });
      } catch (err) {
        logger.error({ err }, "Failed to handle Slack action");
        reply.status(200).send({
          response_type: "ephemeral",
          text: ":x: An error occurred processing your action.",
        });
      }
    },
  });

  app.post(
    "/api/slack/test",
    {
      schema: {
        operationId: "testSlackWebhook",
        summary: "Send a test Slack notification",
        description:
          "Deliver a sample Slack notification to the given webhook URL so " +
          "operators can verify their configuration. URL is SSRF-guarded.",
        tags: ["Repos & Integrations"],
        body: slackTestBodySchema,
        response: {
          200: SlackTestResponseSchema,
          400: SlackTestResponseSchema,
        },
      },
    },
    async (req, reply) => {
      const { webhookUrl, channel } = req.body;

      const sampleTask = {
        id: "00000000-0000-0000-0000-000000000000",
        title: "Test notification from Optio",
        repoUrl: "https://github.com/example/test-repo",
        state: TaskState.COMPLETED,
        prUrl: "https://github.com/example/test-repo/pull/1",
        costUsd: "0.42",
      };

      try {
        await sendSlackNotification(webhookUrl, sampleTask, "completed", channel);
        reply.send({ ok: true, message: "Test notification sent" });
      } catch (err) {
        reply.status(400).send({
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    },
  );

  app.get(
    "/api/slack/status",
    {
      schema: {
        operationId: "getSlackStatus",
        summary: "Get Slack integration status",
        description: "Check whether a global Slack webhook URL has been configured.",
        tags: ["Repos & Integrations"],
        response: { 200: SlackStatusResponseSchema },
      },
    },
    async (_req, reply) => {
      const { getGlobalSlackWebhookUrl } = await import("../services/slack-service.js");
      const globalConfigured = !!(await getGlobalSlackWebhookUrl());
      reply.send({ globalWebhookConfigured: globalConfigured });
    },
  );
}
