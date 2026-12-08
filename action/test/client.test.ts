// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import { BovedaAPIError, BovedaClient, parseRetryAfterMs } from "../src/client.ts";

function jsonResponse(
	status: number,
	body: unknown,
	headers: Record<string, string> = {},
): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			"content-type": "application/json",
			...headers,
		},
	});
}

describe("BovedaClient retry and error policy", () => {
	it("retries GET on 429 honoring Retry-After and succeeds", async () => {
		let calls = 0;
		const delays: number[] = [];

		const client = new BovedaClient("https://boveda.example.com", {
			maxGetAttempts: 3,
			retryBaseDelayMs: 50,
			maxRetryDelayMs: 5000,
			sleep: async (milliseconds) => {
				delays.push(milliseconds);
			},
			fetchImplementation: async () => {
				calls++;
				if (calls === 1) {
					return jsonResponse(
						429,
						{ code: "rate_limited", error: "too many requests" },
						{ "retry-after": "2" },
					);
				}
				return jsonResponse(200, {
					project: "app",
					environment: "prod",
					path: "/",
					recursive: false,
					secrets: [],
				});
			},
		});

		const result = await client.listSecrets("bvd_tok_123", "app", "prod", "/", false);
		assert.equal(calls, 2);
		assert.deepEqual(delays, [2000]);
		assert.deepEqual(result.secrets, []);
	});

	it("retries GET on 5xx with bounded exponential backoff", async () => {
		let calls = 0;
		const delays: number[] = [];

		const client = new BovedaClient("https://boveda.example.com", {
			maxGetAttempts: 4,
			retryBaseDelayMs: 100,
			maxRetryDelayMs: 250,
			sleep: async (milliseconds) => {
				delays.push(milliseconds);
			},
			fetchImplementation: async () => {
				calls++;
				if (calls <= 3) {
					return jsonResponse(503, {
						code: "unavailable",
						error: "upstream temporarily unavailable",
					});
				}
				return jsonResponse(200, {
					project: "app",
					environment: "prod",
					path: "/db",
					name: "password",
					version: 1,
					byte_length: 6,
					sha256: "abc",
					created_at: "2026-01-15T12:00:00Z",
					updated_at: "2026-01-15T12:00:00Z",
					created_by: "ci",
					updated_by: "ci",
					value: "secret",
					encoding: "utf8",
					has_value: true,
				});
			},
		});

		const secret = await client.getSecret("bvd_tok_123", "app", "prod", "/db", "password");
		assert.equal(calls, 4);
		assert.deepEqual(delays, [100, 200, 250]);
		assert.equal(secret.name, "password");
	});

	it("never retries GET on 403 and surfaces code and policy reason verbatim", async () => {
		let calls = 0;
		const secretToken = "bvd_tok_must_not_leak_in_errors";

		const client = new BovedaClient("https://boveda.example.com", {
			maxGetAttempts: 4,
			sleep: async () => {
				assert.fail("should not sleep/retry on 403");
			},
			fetchImplementation: async () => {
				calls++;
				return jsonResponse(403, {
					code: "forbidden",
					error: "forbidden: explicit deny rule matched /release-signing/**",
					reason: "explicit deny rule matched /release-signing/**",
					request_id: "req_403_test",
				});
			},
		});

		await assert.rejects(
			() => client.listSecrets(secretToken, "app", "prod", "/release-signing", false),
			(error: unknown) => {
				assert.ok(error instanceof BovedaAPIError);
				assert.equal(error.statusCode, 403);
				assert.equal(error.code, "forbidden");
				assert.equal(error.reason, "explicit deny rule matched /release-signing/**");
				assert.match(error.message, /code=forbidden/);
				assert.match(error.message, /explicit deny rule matched \/release-signing\/\*\*/);
				assert.match(error.message, /req_403_test/);
				assert.ok(!error.message.includes(secretToken));
				return true;
			},
		);
		assert.equal(calls, 1);
	});

	it("never retries GET on 401 and never retries POST even on 503 or 429", async () => {
		let getCalls = 0;
		let postCalls = 0;

		const client = new BovedaClient("https://boveda.example.com", {
			maxGetAttempts: 4,
			sleep: async () => {
				assert.fail("should not sleep/retry");
			},
			fetchImplementation: async (_url, init) => {
				if (init?.method === "GET") {
					getCalls++;
					return jsonResponse(401, {
						code: "unauthorized",
						error: "unauthorized: token expired",
					});
				}
				postCalls++;
				return jsonResponse(
					503,
					{ code: "unavailable", error: "service unavailable" },
					{ "retry-after": "1" },
				);
			},
		});

		await assert.rejects(
			() => client.listSecrets("bvd_tok_expired", "app", "prod", "/", false),
			(error: unknown) => error instanceof BovedaAPIError && error.statusCode === 401,
		);
		assert.equal(getCalls, 1);

		await assert.rejects(
			() => client.loginOIDC("app-ci", "jwt-token"),
			(error: unknown) => error instanceof BovedaAPIError && error.statusCode === 503,
		);
		assert.equal(postCalls, 1);
	});

	it("parses Retry-After header seconds and HTTP-date formats", () => {
		const now = Date.UTC(2026, 0, 15, 12, 0, 0);
		assert.equal(parseRetryAfterMs("3", 10_000, now), 3000);
		assert.equal(parseRetryAfterMs("999", 10_000, now), 10_000);
		assert.equal(
			parseRetryAfterMs("Thu, 15 Jan 2026 12:00:05 GMT", 10_000, now),
			5000,
		);
		assert.equal(parseRetryAfterMs("invalid", 10_000, now), undefined);
		assert.equal(parseRetryAfterMs(null, 10_000, now), undefined);
	});
});
