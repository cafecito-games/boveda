// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import * as assert from "node:assert/strict";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BovedaAPIError, BovedaClient } from "../src/client.ts";
import { decodeSecretBytes } from "../src/secrets.ts";

const testDirectory = path.dirname(fileURLToPath(import.meta.url));
const fixturesDirectory = path.resolve(testDirectory, "../../api/testdata/fixtures");

async function readFixtureText(fileName: string): Promise<string> {
	return fs.readFile(path.join(fixturesDirectory, fileName), "utf8");
}

function fixtureJsonResponse(status: number, bodyText: string): Response {
	return new Response(bodyText, {
		status,
		headers: {
			"content-type": "application/json",
		},
	});
}

describe("cross-language API fixture contract tests", () => {
	it("parses oidcLogin.ok.json contract fixture", async () => {
		const rawFixture = await readFixtureText("oidcLogin.ok.json");
		const client = new BovedaClient("https://boveda.example.com", {
			fetchImplementation: async (url, init) => {
				assert.equal(String(url), "https://boveda.example.com/v1/auth/oidc/login");
				assert.equal(init?.method, "POST");
				return fixtureJsonResponse(200, rawFixture);
			},
		});

		const response = await client.loginOIDC("ci-oidc", "eyJ.mock.jwt");
		assert.equal(
			response.access_token,
			"bvd_tok_fixture_example_token_0000000000000000",
		);
		assert.equal(response.token_type, "Bearer");
		assert.equal(response.identity_id, "ci-oidc");
		assert.equal(response.identity_name, "CI OIDC");
	});

	it("parses universalLogin.ok.json contract fixture", async () => {
		const rawFixture = await readFixtureText("universalLogin.ok.json");
		const client = new BovedaClient("https://boveda.example.com", {
			fetchImplementation: async (url, init) => {
				assert.equal(
					String(url),
					"https://boveda.example.com/v1/auth/universal/login",
				);
				assert.equal(init?.method, "POST");
				return fixtureJsonResponse(200, rawFixture);
			},
		});

		const response = await client.loginUniversal("worker-demo", "bvd_sec_demo");
		assert.equal(
			response.access_token,
			"bvd_tok_fixture_example_token_0000000000000000",
		);
		assert.equal(response.identity_id, "worker-demo");
		assert.equal(response.identity_name, "Worker Demo");
	});

	it("parses listSecrets.ok.json contract fixture and decodes value", async () => {
		const rawFixture = await readFixtureText("listSecrets.ok.json");
		const client = new BovedaClient("https://boveda.example.com", {
			fetchImplementation: async (url, init) => {
				assert.equal(
					String(url),
					"https://boveda.example.com/v1/projects/platform/envs/prod/secrets?path=%2F&recursive=true&include_values=true",
				);
				assert.equal(init?.method, "GET");
				return fixtureJsonResponse(200, rawFixture);
			},
		});

		const listed = await client.listSecrets(
			"bvd_tok_fixture_example_token_0000000000000000",
			"platform",
			"prod",
			"/",
			true,
		);
		assert.equal(listed.project, "platform");
		assert.equal(listed.environment, "prod");
		assert.equal(listed.recursive, true);
		assert.equal(listed.secrets?.length, 1);

		const firstSecret = listed.secrets?.[0];
		assert.ok(firstSecret);
		assert.equal(firstSecret.name, "db_password");
		assert.equal(firstSecret.version, 2);
		assert.equal(
			decodeSecretBytes(firstSecret).toString("utf8"),
			"demo-secret-value-v2",
		);
	});

	it("parses getSecret.ok.json contract fixture and decodes value", async () => {
		const rawFixture = await readFixtureText("getSecret.ok.json");
		const client = new BovedaClient("https://boveda.example.com", {
			fetchImplementation: async (url, init) => {
				assert.equal(
					String(url),
					"https://boveda.example.com/v1/projects/platform/envs/prod/secrets/db_password?path=%2Fservices%2Fauth&version=latest",
				);
				assert.equal(init?.method, "GET");
				return fixtureJsonResponse(200, rawFixture);
			},
		});

		const secret = await client.getSecret(
			"bvd_tok_fixture_example_token_0000000000000000",
			"platform",
			"prod",
			"/services/auth",
			"db_password",
		);
		assert.equal(secret.name, "db_password");
		assert.equal(secret.path, "/services/auth");
		assert.equal(decodeSecretBytes(secret).toString("utf8"), "demo-secret-value-v2");
	});

	it("parses error.forbidden.json and error.unauthorized.json contract fixtures", async () => {
		const forbiddenFixture = await readFixtureText("error.forbidden.json");
		const unauthorizedFixture = await readFixtureText("error.unauthorized.json");

		const forbiddenClient = new BovedaClient("https://boveda.example.com", {
			fetchImplementation: async () => fixtureJsonResponse(403, forbiddenFixture),
		});

		await assert.rejects(
			() => forbiddenClient.listSecrets("bvd_tok_demo", "platform", "prod", "/", false),
			(error: unknown) => {
				assert.ok(error instanceof BovedaAPIError);
				assert.equal(error.statusCode, 403);
				assert.equal(error.code, "forbidden");
				assert.equal(
					error.apiMessage,
					"forbidden: default deny: no matching allow rule",
				);
				assert.equal(error.requestId, "req_fixture_001");
				return true;
			},
		);

		const unauthorizedClient = new BovedaClient("https://boveda.example.com", {
			fetchImplementation: async () =>
				fixtureJsonResponse(401, unauthorizedFixture),
		});

		await assert.rejects(
			() =>
				unauthorizedClient.listSecrets("bvd_tok_demo", "platform", "prod", "/", false),
			(error: unknown) => {
				assert.ok(error instanceof BovedaAPIError);
				assert.equal(error.statusCode, 401);
				assert.equal(error.code, "unauthorized");
				assert.equal(error.apiMessage, "unauthorized: missing bearer token");
				assert.equal(error.requestId, "req_fixture_001");
				return true;
			},
		);
	});
});
