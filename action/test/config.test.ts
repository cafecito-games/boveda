// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
	STATE_KEY_ALLOW_INSECURE_HTTP,
	STATE_KEY_REVOKE_TOKEN,
	STATE_KEY_TOKEN,
	STATE_KEY_URL,
	STATE_KEY_WRITTEN_FILES,
	normalizeBaseUrl,
	normalizeFolderPath,
	parseActionConfig,
	parseKeyMap,
	parsePostState,
	parseSecretSelector,
	parseWriteFiles,
} from "../src/config.ts";

function makeInputGetter(values: Record<string, string>): (name: string) => string {
	return (name: string) => values[name] ?? "";
}

describe("config parsing and validation", () => {
	it("parses OIDC configuration with default audience equal to normalized url", () => {
		const masked: string[] = [];
		const config = parseActionConfig(
			makeInputGetter({
				url: "https://boveda.example.com///",
				"identity-id": "app-ci",
				project: "uzir",
				environment: "prod",
			}),
			(value) => masked.push(value),
		);

		assert.equal(config.url, "https://boveda.example.com");
		assert.equal(config.allowInsecureHttp, false);
		assert.deepEqual(config.auth, {
			mode: "oidc",
			identityId: "app-ci",
			audience: "https://boveda.example.com",
		});
		assert.equal(config.project, "uzir");
		assert.equal(config.environment, "prod");
		assert.equal(config.path, "/");
		assert.equal(config.recursive, false);
		assert.equal(config.exportEnv, true);
		assert.equal(config.exportToken, false);
		assert.equal(config.revokeToken, true);
		assert.deepEqual(masked, []);
	});

	it("parses OIDC configuration with explicit audience", () => {
		const config = parseActionConfig(
			makeInputGetter({
				url: "https://boveda.example.com",
				"identity-id": "app-ci",
				audience: "boveda-prod",
				project: "uzir",
				environment: "prod",
			}),
			() => {},
		);

		assert.deepEqual(config.auth, {
			mode: "oidc",
			identityId: "app-ci",
			audience: "boveda-prod",
		});
	});

	it("masks client-secret immediately even when subsequent validation fails", () => {
		const masked: string[] = [];
		assert.throws(
			() =>
				parseActionConfig(
					makeInputGetter({
						url: "http://boveda.example.com",
						"client-id": "worker-1",
						"client-secret": "bvd_sec_super_secret_value",
						project: "uzir",
						environment: "prod",
					}),
					(value) => masked.push(value),
				),
			/https:\/\//,
		);
		assert.ok(masked.includes("bvd_sec_super_secret_value"));
	});

	it("rejects non-HTTPS urls unless allow-insecure-http is true", () => {
		assert.throws(
			() => normalizeBaseUrl("http://127.0.0.1:8443", false),
			/allow-insecure-http/,
		);
		assert.equal(
			normalizeBaseUrl("http://127.0.0.1:8443/", true),
			"http://127.0.0.1:8443",
		);
		assert.throws(
			() => normalizeBaseUrl("file:///etc/passwd", true),
			/unsupported scheme/,
		);
		assert.throws(
			() => normalizeBaseUrl("https://user:pass@boveda.example.com", false),
			/credentials/,
		);
		assert.throws(
			() => normalizeBaseUrl("https://boveda.example.com?foo=bar", false),
			/query parameters/,
		);
	});

	it("rejects missing, partial, or ambiguous authentication configurations", () => {
		assert.throws(
			() =>
				parseActionConfig(
					makeInputGetter({
						url: "https://boveda.example.com",
						project: "uzir",
						environment: "prod",
					}),
					() => {},
				),
			/Missing authentication/,
		);

		assert.throws(
			() =>
				parseActionConfig(
					makeInputGetter({
						url: "https://boveda.example.com",
						"identity-id": "app-ci",
						"client-id": "worker-1",
						"client-secret": "bvd_sec_123",
						project: "uzir",
						environment: "prod",
					}),
					() => {},
				),
			/Ambiguous authentication/,
		);

		assert.throws(
			() =>
				parseActionConfig(
					makeInputGetter({
						url: "https://boveda.example.com",
						"client-id": "worker-1",
						project: "uzir",
						environment: "prod",
					}),
					() => {},
				),
			/Incomplete Universal Auth/,
		);
	});

	it("normalizes folder paths and rejects traversal segments", () => {
		assert.equal(normalizeFolderPath(""), "/");
		assert.equal(normalizeFolderPath("/"), "/");
		assert.equal(normalizeFolderPath("app//ios/"), "/app/ios");
		assert.throws(() => normalizeFolderPath("/app/../other"), /invalid path segment/);
		assert.throws(() => normalizeFolderPath("/./app"), /invalid path segment/);
	});

	it("parses secret selectors, key-map, and write-files", () => {
		assert.deepEqual(
			parseSecretSelector("# comment\nFOO, BAR\nBAZ\nFOO\n"),
			["FOO", "BAR", "BAZ"],
		);

		const keyMap = parseKeyMap("# map\napp_key: APP_STORE_KEY\ndb_url: DATABASE_URL\n");
		assert.equal(keyMap.get("app_key"), "APP_STORE_KEY");
		assert.equal(keyMap.get("db_url"), "DATABASE_URL");
		assert.throws(() => parseKeyMap("missing_colon"), /Invalid 'key-map'/);
		assert.throws(() => parseKeyMap("dup: A\ndup: B"), /Duplicate 'key-map'/);
		assert.throws(() => parseKeyMap("bad: BAD=NAME"), /not a valid environment variable/);

		const writeFiles = parseWriteFiles("auth_key: apple/AuthKey.p8\ncert: certs/dist.p12");
		assert.equal(writeFiles.get("auth_key"), "apple/AuthKey.p8");
		assert.equal(writeFiles.get("cert"), "certs/dist.p12");
	});

	it("parses saved post state resiliently", () => {
		const validState = parsePostState(
			makeInputGetter({
				[STATE_KEY_URL]: "https://boveda.example.com",
				[STATE_KEY_TOKEN]: "bvd_tok_abc",
				[STATE_KEY_REVOKE_TOKEN]: "true",
				[STATE_KEY_ALLOW_INSECURE_HTTP]: "false",
				[STATE_KEY_WRITTEN_FILES]: JSON.stringify(["/tmp/a.p8", "/tmp/b.p12"]),
			}),
		);
		assert.equal(validState.url, "https://boveda.example.com");
		assert.equal(validState.token, "bvd_tok_abc");
		assert.equal(validState.revokeToken, true);
		assert.equal(validState.allowInsecureHttp, false);
		assert.deepEqual(validState.writtenFiles, ["/tmp/a.p8", "/tmp/b.p12"]);

		const brokenFilesState = parsePostState(
			makeInputGetter({
				[STATE_KEY_WRITTEN_FILES]: "not-json",
			}),
		);
		assert.deepEqual(brokenFilesState.writtenFiles, []);
	});
});
