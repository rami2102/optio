import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createHmac } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { buildRouteTestApp } from "../test-utils/build-route-test-app.js";

// ─── Mocks ───

const mockHandleSlackAction = vi.fn();
const mockSendSlackNotification = vi.fn();
const mockGetGlobalSlackWebhookUrl = vi.fn();

vi.mock("../services/slack-service.js", () => ({
  handleSlackAction: (...args: unknown[]) => mockHandleSlackAction(...args),
  sendSlackNotification: (...args: unknown[]) => mockSendSlackNotification(...args),
  getGlobalSlackWebhookUrl: (...args: unknown[]) => mockGetGlobalSlackWebhookUrl(...args),
}));

vi.mock("../logger.js", () => ({
  logger: { error: vi.fn(), warn: vi.fn() },
}));

import { slackRoutes } from "./slack.js";

// ─── Helpers ───

const SLACK_SECRET = "test-slack-signing-secret";

async function buildTestApp(): Promise<FastifyInstance> {
  return buildRouteTestApp(slackRoutes);
}

function slackSign(rawBody: string, timestamp: number, secret: string = SLACK_SECRET): string {
  const basestring = `v0:${timestamp}:${rawBody}`;
  return "v0=" + createHmac("sha256", secret).update(basestring).digest("hex");
}

function injectSigned(app: FastifyInstance, rawBody: string, contentType = "application/json") {
  const ts = Math.floor(Date.now() / 1000);
  return app.inject({
    method: "POST",
    url: "/api/webhooks/slack/actions",
    headers: {
      "content-type": contentType,
      "x-slack-request-timestamp": String(ts),
      "x-slack-signature": slackSign(rawBody, ts),
    },
    payload: rawBody,
  });
}

describe("POST /api/webhooks/slack/actions", () => {
  let app: FastifyInstance;
  let prevSecret: string | undefined;

  beforeEach(async () => {
    vi.clearAllMocks();
    prevSecret = process.env.SLACK_SIGNING_SECRET;
    process.env.SLACK_SIGNING_SECRET = SLACK_SECRET;
    app = await buildTestApp();
  });

  afterEach(() => {
    if (prevSecret === undefined) delete process.env.SLACK_SIGNING_SECRET;
    else process.env.SLACK_SIGNING_SECRET = prevSecret;
  });

  it("handles a valid Slack action", async () => {
    mockHandleSlackAction.mockResolvedValue({ text: "Task retried successfully" });

    const body = JSON.stringify({
      actions: [{ action_id: "retry_task", value: "task-1" }],
    });
    const res = await injectSigned(app, body);

    expect(res.statusCode).toBe(200);
    expect(res.json().text).toBe("Task retried successfully");
    expect(res.json().response_type).toBe("ephemeral");
  });

  it("handles Slack JSON-wrapped payload field", async () => {
    mockHandleSlackAction.mockResolvedValue({ text: "Done" });

    const innerPayload = JSON.stringify({
      actions: [{ action_id: "cancel_task", value: "task-2" }],
    });
    // The route also accepts `{ payload: "<json string>" }` which Slack uses
    // when posting form-encoded bodies; here we send it as JSON since the
    // test harness doesn't register the formbody parser.
    const body = JSON.stringify({ payload: innerPayload });
    const res = await injectSigned(app, body);

    expect(res.statusCode).toBe(200);
    expect(mockHandleSlackAction).toHaveBeenCalledWith("cancel_task", "task-2");
  });

  it("returns 400 when no actions in payload", async () => {
    const body = JSON.stringify({ data: "no actions" });
    const res = await injectSigned(app, body);

    expect(res.statusCode).toBe(400);
    expect(res.json().error).toBe("No actions in payload");
  });

  it("returns 400 when action format is invalid", async () => {
    const body = JSON.stringify({ actions: [{ invalid: true }] });
    const res = await injectSigned(app, body);

    expect(res.statusCode).toBe(400);
    expect(res.json().error).toBe("Invalid action format");
  });

  it("returns 200 with error message on handler failure", async () => {
    mockHandleSlackAction.mockRejectedValue(new Error("Internal error"));

    const body = JSON.stringify({
      actions: [{ action_id: "retry_task", value: "task-1" }],
    });
    const res = await injectSigned(app, body);

    // Slack expects 200 even on error
    expect(res.statusCode).toBe(200);
    expect(res.json().text).toContain("error");
  });

  it("returns 401 when SLACK_SIGNING_SECRET is not configured", async () => {
    delete process.env.SLACK_SIGNING_SECRET;
    const body = JSON.stringify({
      actions: [{ action_id: "retry_task", value: "task-1" }],
    });
    const res = await injectSigned(app, body);

    expect(res.statusCode).toBe(401);
    expect(mockHandleSlackAction).not.toHaveBeenCalled();
  });

  it("returns 401 when signature header is missing", async () => {
    const body = JSON.stringify({
      actions: [{ action_id: "retry_task", value: "task-1" }],
    });
    const res = await app.inject({
      method: "POST",
      url: "/api/webhooks/slack/actions",
      headers: { "content-type": "application/json" },
      payload: body,
    });

    expect(res.statusCode).toBe(401);
    expect(mockHandleSlackAction).not.toHaveBeenCalled();
  });

  it("returns 401 when signature is forged with the wrong secret", async () => {
    const body = JSON.stringify({
      actions: [{ action_id: "retry_task", value: "task-1" }],
    });
    const ts = Math.floor(Date.now() / 1000);
    const res = await app.inject({
      method: "POST",
      url: "/api/webhooks/slack/actions",
      headers: {
        "content-type": "application/json",
        "x-slack-request-timestamp": String(ts),
        "x-slack-signature": slackSign(body, ts, "wrong-secret"),
      },
      payload: body,
    });

    expect(res.statusCode).toBe(401);
    expect(mockHandleSlackAction).not.toHaveBeenCalled();
  });

  it("returns 401 when timestamp is older than 5 minutes", async () => {
    const body = JSON.stringify({
      actions: [{ action_id: "retry_task", value: "task-1" }],
    });
    const ts = Math.floor(Date.now() / 1000) - 60 * 10; // 10 min old
    const res = await app.inject({
      method: "POST",
      url: "/api/webhooks/slack/actions",
      headers: {
        "content-type": "application/json",
        "x-slack-request-timestamp": String(ts),
        "x-slack-signature": slackSign(body, ts),
      },
      payload: body,
    });

    expect(res.statusCode).toBe(401);
    expect(mockHandleSlackAction).not.toHaveBeenCalled();
  });
});

describe("POST /api/slack/test", () => {
  let app: FastifyInstance;

  beforeEach(async () => {
    vi.clearAllMocks();
    app = await buildTestApp();
  });

  it("sends a test notification", async () => {
    mockSendSlackNotification.mockResolvedValue(undefined);

    const res = await app.inject({
      method: "POST",
      url: "/api/slack/test",
      payload: { webhookUrl: "https://hooks.slack.com/services/xxx" },
    });

    expect(res.statusCode).toBe(200);
    expect(res.json().ok).toBe(true);
  });

  it("returns 400 on notification failure", async () => {
    mockSendSlackNotification.mockRejectedValue(new Error("Invalid webhook URL"));

    const res = await app.inject({
      method: "POST",
      url: "/api/slack/test",
      payload: { webhookUrl: "https://hooks.slack.com/services/xxx" },
    });

    expect(res.statusCode).toBe(400);
    expect(res.json().ok).toBe(false);
  });
});

describe("GET /api/slack/status", () => {
  let app: FastifyInstance;

  beforeEach(async () => {
    vi.clearAllMocks();
    app = await buildTestApp();
  });

  it("returns Slack configuration status", async () => {
    mockGetGlobalSlackWebhookUrl.mockResolvedValue("https://hooks.slack.com/services/xxx");

    const res = await app.inject({ method: "GET", url: "/api/slack/status" });

    expect(res.statusCode).toBe(200);
    expect(res.json().globalWebhookConfigured).toBe(true);
  });

  it("returns false when no global webhook is configured", async () => {
    mockGetGlobalSlackWebhookUrl.mockResolvedValue(null);

    const res = await app.inject({ method: "GET", url: "/api/slack/status" });

    expect(res.statusCode).toBe(200);
    expect(res.json().globalWebhookConfigured).toBe(false);
  });
});
