// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import * as assert from "node:assert/strict";
import { execFile } from "node:child_process";
import * as fs from "node:fs/promises";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { STATE_KEY_TOKEN } from "../src/config.ts";
import { type CoreAdapter, runMain } from "../src/main.ts";
import { runPost } from "../src/post.ts";

const execFileAsync = promisify(execFile);
const testDirectory = path.dirname(fileURLToPath(import.meta.url));
const distDirectory = path.resolve(testDirectory, "../dist");

interface MockCoreHarness {
	adapter: CoreAdapter;
	state: Map<string, string>;
	masked: string[];
	exported: Map<string, string>;
	outputs: Map<string, string>;
	infos: string[];
	warnings: string[];
	failed: string[];
	events: string[];
	oidcAudiences: Array<string | undefined>;
}

function createMockCore(
	inputs: Record<string, string>,
	options: {
		idToken?: string;
		idTokenError?: Error;
	} = {},
): MockCoreHarness {
	const state = new Map<string, string>();
	const masked: string[] = [];
	const exported = new Map<string, string>();
	const outputs = new Map<string, string>();
	const infos: string[] = [];
	const warnings: string[] = [];
	const failed: string[] = [];
	const events: string[] = [];
	const oidcAudiences: Array<string | undefined> = [];

	const adapter: CoreAdapter = {
		getInput: (name) => inputs[name] ?? "",
		getState: (name) => state.get(name) ?? "",
		saveState: (name, value) => {
			state.set(name, value);
		},
		setSecret: (value) => {
			masked.push(value);
			events.push(`mask:${value}`);
		},
		exportVariable: (name, value) => {
			exported.set(name, value);
			events.push(`export:${name}`);
		},
		setOutput: (name, value) => {
			outputs.set(name, value);
		},
		getIDToken: async (audience) => {
			oidcAudiences.push(audience);
			if (options.idTokenError) {
				throw options.idTokenError;
			}
			return options.idToken ?? "eyJ.mock.oidc.jwt";
		},
		info: (message) => {
			infos.push(message);
		},
		warning: (message) => {
			warnings.push(message);
		},
		setFailed: (message) => {
			failed.push(message);
		},
	};

	return {
		adapter,
		state,
		masked,
		exported,
		outputs,
		infos,
		warnings,
		failed,
		events,
		oidcAudiences,
	};
}

async function startMockServer(
	handler: (
		request: http.IncomingMessage,
		body: string,
		response: http.ServerResponse,
	) => void,
): Promise<{ url: string; close: () => Promise<void> }> {
	const server = http.createServer((request, response) => {
		const chunks: Buffer[] = [];
		request.on("data", (chunk: Buffer) => chunks.push(chunk));
		request.on("end", () => {
			handler(request, Buffer.concat(chunks).toString("utf8"), response);
		});
	});

	await new Promise<void>((resolve) => {
		server.listen(0, "127.0.0.1", () => resolve());
	});
	const address = server.address();
	assert.ok(address && typeof address === "object");

	return {
		url: `http://127.0.0.1:${address.port}`,
		close: () =>
			new Promise<void>((resolve, reject) => {
				server.close((error) => (error ? reject(error) : resolve()));
			}),
	};
}

describe("end-to-end main and post action lifecycle", () => {
	it("authenticates via OIDC, masks multiline secrets before export, writes 0600 files, and cleans up in post", async () => {
		const pemKey = [
			"-----BEGIN PRIVATE KEY-----",
			"SecretPemLineOne123456",
			"SecretPemLineTwo789012",
			"-----END PRIVATE KEY-----",
			"",
		].join("\n");
		const binaryCert = Buffer.from([0x30, 0x82, 0x00, 0x10, 0xfe, 0xed, 0xfa, 0xce]);
		const issuedToken = "bvd_tok_oidc_session_xyz";
		const revokedTokens: string[] = [];

		const mockServer = await startMockServer((request, body, response) => {
			if (request.method === "POST" && request.url === "/v1/auth/oidc/login") {
				const parsed = JSON.parse(body) as { identity_id: string; jwt: string };
				assert.equal(parsed.identity_id, "ios-release-ci");
				assert.equal(parsed.jwt, "eyJ.oidc.token.value");
				response.writeHead(200, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						access_token: issuedToken,
						token_type: "Bearer",
						expires_at: "2026-01-15T12:15:00Z",
						max_expires_at: "2026-01-15T14:00:00Z",
						identity_id: "ios-release-ci",
						identity_name: "iOS Release CI",
					}),
				);
				return;
			}

			if (
				request.method === "GET" &&
				request.url ===
					"/v1/projects/boveda-ios/envs/prod/secrets?path=%2Fsigning&recursive=false&include_values=true"
			) {
				assert.equal(request.headers.authorization, `Bearer ${issuedToken}`);
				response.writeHead(200, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						project: "boveda-ios",
						environment: "prod",
						path: "/signing",
						recursive: false,
						secrets: [
							{
								project: "boveda-ios",
								environment: "prod",
								path: "/signing",
								name: "asc_key",
								version: 3,
								byte_length: Buffer.byteLength(pemKey),
								sha256: "sha1",
								created_at: "2026-01-15T12:00:00Z",
								updated_at: "2026-01-15T12:00:00Z",
								created_by: "admin",
								updated_by: "admin",
								value: pemKey,
								encoding: "utf8",
								has_value: true,
							},
							{
								project: "boveda-ios",
								environment: "prod",
								path: "/signing",
								name: "dist_cert",
								version: 1,
								byte_length: binaryCert.length,
								sha256: "sha2",
								created_at: "2026-01-15T12:00:00Z",
								updated_at: "2026-01-15T12:00:00Z",
								created_by: "admin",
								updated_by: "admin",
								value: binaryCert.toString("base64"),
								encoding: "base64",
								has_value: true,
							},
						],
					}),
				);
				return;
			}

			if (request.method === "POST" && request.url === "/v1/auth/token/revoke") {
				revokedTokens.push(String(request.headers.authorization ?? ""));
				response.writeHead(204);
				response.end();
				return;
			}

			response.writeHead(404);
			response.end();
		});

		const runnerTemp = await fs.mkdtemp(path.join(os.tmpdir(), "boveda-runner-temp-"));
		try {
			const harness = createMockCore(
				{
					url: mockServer.url,
					"allow-insecure-http": "true",
					"identity-id": "ios-release-ci",
					project: "boveda-ios",
					environment: "prod",
					path: "/signing",
					"env-prefix": "IOS_",
					"key-map": "asc_key: APP_STORE_CONNECT_KEY",
					"write-files": "asc_key: apple/AuthKey.p8\ndist_cert: apple/dist.p12",
				},
				{ idToken: "eyJ.oidc.token.value" },
			);

			const mainResult = await runMain({
				core: harness.adapter,
				env: { RUNNER_TEMP: runnerTemp },
			});

			assert.deepEqual(harness.oidcAudiences, [mockServer.url]);
			assert.equal(mainResult.secretCount, 2);
			assert.deepEqual(mainResult.exportedKeys, [
				"APP_STORE_CONNECT_KEY",
				"IOS_dist_cert",
			]);
			assert.equal(harness.outputs.get("secret-count"), "2");
			assert.equal(
				harness.outputs.get("exported-keys"),
				JSON.stringify(["APP_STORE_CONNECT_KEY", "IOS_dist_cert"]),
			);

			// Verify masking happened BEFORE any export.
			assert.ok(harness.masked.includes(issuedToken));
			assert.ok(harness.masked.includes("SecretPemLineOne123456"));
			assert.ok(harness.masked.includes("SecretPemLineTwo789012"));
			assert.ok(harness.masked.includes(binaryCert.toString("base64")));
			const maskLineIndex = harness.events.indexOf("mask:SecretPemLineOne123456");
			const exportKeyIndex = harness.events.indexOf("export:APP_STORE_CONNECT_KEY");
			assert.ok(maskLineIndex >= 0 && exportKeyIndex > maskLineIndex);

			assert.equal(harness.exported.get("APP_STORE_CONNECT_KEY"), pemKey);
			assert.equal(
				harness.exported.get("IOS_dist_cert"),
				binaryCert.toString("base64"),
			);

			const writtenP8 = mainResult.writtenFiles.asc_key;
			const writtenP12 = mainResult.writtenFiles.dist_cert;
			assert.ok(writtenP8 && writtenP12);
			assert.equal(await fs.readFile(writtenP8, "utf8"), pemKey);
			assert.deepEqual(await fs.readFile(writtenP12), binaryCert);
			assert.equal((await fs.stat(writtenP8)).mode & 0o777, 0o600);
			assert.equal((await fs.stat(writtenP12)).mode & 0o777, 0o600);

			// Outputs must never contain secret values.
			for (const outputValue of harness.outputs.values()) {
				assert.ok(!outputValue.includes("SecretPemLineOne123456"));
				assert.ok(!outputValue.includes(issuedToken));
			}

			// Run post hook and verify files are deleted and token is revoked.
			const postResult = await runPost({
				core: harness.adapter,
				env: { RUNNER_TEMP: runnerTemp },
			});
			assert.equal(postResult.removedFiles, 2);
			assert.equal(postResult.tokenRevoked, true);
			assert.deepEqual(revokedTokens, [`Bearer ${issuedToken}`]);
			await assert.rejects(() => fs.stat(writtenP8));
			await assert.rejects(() => fs.stat(writtenP12));
		} finally {
			await mockServer.close();
			await fs.rm(runnerTemp, { recursive: true, force: true });
		}
	});

	it("provides actionable error mentioning permissions: id-token: write when OIDC env is unavailable", async () => {
		const harness = createMockCore(
			{
				url: "https://boveda.example.com",
				"identity-id": "app-ci",
				project: "app",
				environment: "prod",
			},
			{
				idTokenError: new Error(
					"Unable to get ACTIONS_ID_TOKEN_REQUEST_URL env variable",
				),
			},
		);

		await assert.rejects(
			() => runMain({ core: harness.adapter }),
			/permissions: id-token: write/,
		);
	});

	it("authenticates via Universal Auth, fetches selective secrets, exports BOVEDA_TOKEN, and tolerates expired token on post", async () => {
		const issuedToken = "bvd_tok_universal_abc";
		const requestedPaths: string[] = [];

		const mockServer = await startMockServer((request, body, response) => {
			if (request.method === "POST" && request.url === "/v1/auth/universal/login") {
				const parsed = JSON.parse(body) as {
					client_id: string;
					client_secret: string;
				};
				assert.equal(parsed.client_id, "worker-ci");
				assert.equal(parsed.client_secret, "bvd_sec_worker_secret");
				response.writeHead(200, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						access_token: issuedToken,
						token_type: "Bearer",
						expires_at: "2026-01-15T12:15:00Z",
						max_expires_at: "2026-01-15T14:00:00Z",
						identity_id: "worker-ci",
						identity_name: "Worker CI",
					}),
				);
				return;
			}

			if (request.method === "GET" && request.url?.startsWith("/v1/projects/app/envs/staging/secrets/")) {
				requestedPaths.push(request.url);
				const name = request.url.includes("/db_pass") ? "db_pass" : "api_key";
				response.writeHead(200, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						project: "app",
						environment: "staging",
						path: "/backend",
						name,
						version: 1,
						byte_length: 9,
						sha256: "abc",
						created_at: "2026-01-15T12:00:00Z",
						updated_at: "2026-01-15T12:00:00Z",
						created_by: "admin",
						updated_by: "admin",
						value: `val_${name}`,
						encoding: "utf8",
						has_value: true,
					}),
				);
				return;
			}

			if (request.method === "POST" && request.url === "/v1/auth/token/revoke") {
				response.writeHead(401, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						code: "unauthorized",
						error: "unauthorized: token expired",
					}),
				);
				return;
			}

			response.writeHead(404);
			response.end();
		});

		try {
			const harness = createMockCore({
				url: mockServer.url,
				"allow-insecure-http": "true",
				"client-id": "worker-ci",
				"client-secret": "bvd_sec_worker_secret",
				project: "app",
				environment: "staging",
				path: "/backend",
				secrets: "db_pass, api_key",
				"export-token": "true",
			});

			const mainResult = await runMain({ core: harness.adapter });
			assert.equal(mainResult.secretCount, 2);
			assert.deepEqual(mainResult.exportedKeys, [
				"db_pass",
				"api_key",
				"BOVEDA_TOKEN",
			]);
			assert.equal(harness.exported.get("BOVEDA_TOKEN"), issuedToken);
			assert.ok(harness.masked.includes("bvd_sec_worker_secret"));
			assert.deepEqual(requestedPaths, [
				"/v1/projects/app/envs/staging/secrets/db_pass?path=%2Fbackend&version=latest",
				"/v1/projects/app/envs/staging/secrets/api_key?path=%2Fbackend&version=latest",
			]);

			// Post hook should tolerate 401 gracefully without failing or warning.
			const postResult = await runPost({ core: harness.adapter });
			assert.equal(postResult.tokenRevoked, false);
			assert.equal(harness.warnings.length, 0);
			assert.ok(harness.infos.some((line) => line.includes("already expired")));
		} finally {
			await mockServer.close();
		}
	});

	it("still saves token for post revocation if secret fetch fails with 403", async () => {
		const issuedToken = "bvd_tok_revoke_after_403";
		let revoked = false;

		const mockServer = await startMockServer((request, _body, response) => {
			if (request.method === "POST" && request.url === "/v1/auth/oidc/login") {
				response.writeHead(200, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						access_token: issuedToken,
						token_type: "Bearer",
						expires_at: "2026-01-15T12:15:00Z",
						max_expires_at: "2026-01-15T14:00:00Z",
						identity_id: "restricted-ci",
						identity_name: "Restricted CI",
					}),
				);
				return;
			}
			if (request.method === "GET") {
				response.writeHead(403, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						code: "forbidden",
						error: "forbidden: policy denied /prod/signing",
					}),
				);
				return;
			}
			if (request.method === "POST" && request.url === "/v1/auth/token/revoke") {
				revoked = request.headers.authorization === `Bearer ${issuedToken}`;
				response.writeHead(204);
				response.end();
				return;
			}
			response.writeHead(404);
			response.end();
		});

		try {
			const harness = createMockCore({
				url: mockServer.url,
				"allow-insecure-http": "true",
				"identity-id": "restricted-ci",
				project: "app",
				environment: "prod",
				path: "/signing",
			});

			await assert.rejects(
				() => runMain({ core: harness.adapter }),
				/code=forbidden: forbidden: policy denied \/prod\/signing/,
			);
			assert.equal(harness.state.get(STATE_KEY_TOKEN), issuedToken);

			const postResult = await runPost({ core: harness.adapter });
			assert.equal(postResult.tokenRevoked, true);
			assert.equal(revoked, true);
		} finally {
			await mockServer.close();
		}
	});

	it("supports custom OIDC audience, recursive selective fetch, and skips token revocation when revoke-token is false", async () => {
		const issuedToken = "bvd_tok_recursive_custom_aud";
		let revokeCalled = false;

		const mockServer = await startMockServer((request, _body, response) => {
			if (request.method === "POST" && request.url === "/v1/auth/oidc/login") {
				response.writeHead(200, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						access_token: issuedToken,
						token_type: "Bearer",
						expires_at: "2026-01-15T12:15:00Z",
						max_expires_at: "2026-01-15T14:00:00Z",
						identity_id: "deploy-ci",
						identity_name: "Deploy CI",
					}),
				);
				return;
			}
			if (
				request.method === "GET" &&
				request.url ===
					"/v1/projects/app/envs/prod/secrets?path=%2F&recursive=true&include_values=true"
			) {
				response.writeHead(200, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						project: "app",
						environment: "prod",
						path: "/",
						recursive: true,
						secrets: [
							{
								project: "app",
								environment: "prod",
								path: "/db",
								name: "db_url",
								version: 1,
								byte_length: 10,
								sha256: "a",
								created_at: "2026-01-15T12:00:00Z",
								updated_at: "2026-01-15T12:00:00Z",
								created_by: "admin",
								updated_by: "admin",
								value: "postgres://",
								encoding: "utf8",
								has_value: true,
							},
							{
								project: "app",
								environment: "prod",
								path: "/cache",
								name: "redis_url",
								version: 1,
								byte_length: 8,
								sha256: "b",
								created_at: "2026-01-15T12:00:00Z",
								updated_at: "2026-01-15T12:00:00Z",
								created_by: "admin",
								updated_by: "admin",
								value: "redis://",
								encoding: "utf8",
								has_value: true,
							},
						],
					}),
				);
				return;
			}
			if (request.method === "POST" && request.url === "/v1/auth/token/revoke") {
				revokeCalled = true;
				response.writeHead(204);
				response.end();
				return;
			}
			response.writeHead(404);
			response.end();
		});

		const runnerTemp = await fs.mkdtemp(path.join(os.tmpdir(), "boveda-rec-temp-"));
		try {
			const harness = createMockCore({
				url: mockServer.url,
				"allow-insecure-http": "true",
				"identity-id": "deploy-ci",
				audience: "boveda-custom-aud",
				project: "app",
				environment: "prod",
				recursive: "true",
				secrets: "db_url",
				"export-env": "false",
				"write-files": "db_url: db.txt",
				"revoke-token": "false",
			});

			const mainResult = await runMain({
				core: harness.adapter,
				env: { RUNNER_TEMP: runnerTemp },
			});
			assert.deepEqual(harness.oidcAudiences, ["boveda-custom-aud"]);
			assert.equal(mainResult.secretCount, 1);
			assert.deepEqual(mainResult.exportedKeys, []);
			const written = mainResult.writtenFiles.db_url;
			assert.ok(written);
			assert.equal(await fs.readFile(written, "utf8"), "postgres://");

			const postResult = await runPost({
				core: harness.adapter,
				env: { RUNNER_TEMP: runnerTemp },
			});
			assert.equal(postResult.removedFiles, 1);
			assert.equal(postResult.tokenRevoked, false);
			assert.equal(revokeCalled, false);
			await assert.rejects(() => fs.stat(written));

			// Missing requested secret fails closed.
			const missingHarness = createMockCore({
				url: mockServer.url,
				"allow-insecure-http": "true",
				"identity-id": "deploy-ci",
				project: "app",
				environment: "prod",
				recursive: "true",
				secrets: "does_not_exist",
			});
			await assert.rejects(
				() => runMain({ core: missingHarness.adapter }),
				/Requested secret\(s\) not found/,
			);
		} finally {
			await mockServer.close();
			await fs.rm(runnerTemp, { recursive: true, force: true });
		}
	});

	it("runs the bundled dist/main.js and dist/post.js end-to-end as Node processes", async () => {
		const issuedToken = "bvd_tok_bundle_smoke";
		let revoked = false;

		const mockServer = await startMockServer((request, _body, response) => {
			if (request.method === "POST" && request.url === "/v1/auth/universal/login") {
				response.writeHead(200, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						access_token: issuedToken,
						token_type: "Bearer",
						expires_at: "2026-01-15T12:15:00Z",
						max_expires_at: "2026-01-15T14:00:00Z",
						identity_id: "bundle-ci",
						identity_name: "Bundle CI",
					}),
				);
				return;
			}
			if (request.method === "GET" && request.url?.startsWith("/v1/projects/smoke/envs/ci/secrets")) {
				response.writeHead(200, { "content-type": "application/json" });
				response.end(
					JSON.stringify({
						project: "smoke",
						environment: "ci",
						path: "/",
						recursive: false,
						secrets: [
							{
								project: "smoke",
								environment: "ci",
								path: "/",
								name: "deploy_key",
								version: 1,
								byte_length: 12,
								sha256: "abc",
								created_at: "2026-01-15T12:00:00Z",
								updated_at: "2026-01-15T12:00:00Z",
								created_by: "admin",
								updated_by: "admin",
								value: "lineA\nlineB",
								encoding: "utf8",
								has_value: true,
							},
						],
					}),
				);
				return;
			}
			if (request.method === "POST" && request.url === "/v1/auth/token/revoke") {
				revoked = request.headers.authorization === `Bearer ${issuedToken}`;
				response.writeHead(204);
				response.end();
				return;
			}
			response.writeHead(404);
			response.end();
		});

		const sandbox = await fs.mkdtemp(path.join(os.tmpdir(), "boveda-bundle-test-"));
		const runnerTemp = path.join(sandbox, "temp");
		const githubEnvFile = path.join(sandbox, "github_env");
		const githubOutputFile = path.join(sandbox, "github_output");
		const githubStateFile = path.join(sandbox, "github_state");
		await fs.mkdir(runnerTemp, { recursive: true });
		await fs.writeFile(githubEnvFile, "");
		await fs.writeFile(githubOutputFile, "");
		await fs.writeFile(githubStateFile, "");

		try {
			const mainExec = await execFileAsync(
				process.execPath,
				[path.join(distDirectory, "main.js")],
				{
					env: {
						...process.env,
						RUNNER_TEMP: runnerTemp,
						GITHUB_ENV: githubEnvFile,
						GITHUB_OUTPUT: githubOutputFile,
						GITHUB_STATE: githubStateFile,
						INPUT_URL: mockServer.url,
						"INPUT_ALLOW-INSECURE-HTTP": "true",
						"INPUT_CLIENT-ID": "bundle-ci",
						"INPUT_CLIENT-SECRET": "bvd_sec_bundle_secret",
						INPUT_PROJECT: "smoke",
						INPUT_ENVIRONMENT: "ci",
						"INPUT_WRITE-FILES": "deploy_key: keys/deploy.pem",
					},
				},
			);

			assert.match(mainExec.stdout, /::add-mask::lineA/);
			assert.match(mainExec.stdout, /::add-mask::lineB/);

			const envFileContent = await fs.readFile(githubEnvFile, "utf8");
			assert.match(envFileContent, /deploy_key<<ghadelimiter_/);
			assert.match(envFileContent, /lineA\nlineB/);

			const writtenFile = path.join(await fs.realpath(runnerTemp), "keys", "deploy.pem");
			assert.equal(await fs.readFile(writtenFile, "utf8"), "lineA\nlineB");
			assert.equal((await fs.stat(writtenFile)).mode & 0o777, 0o600);

			// Parse GITHUB_STATE file into STATE_* env vars for post.js.
			const stateEnv = parseGitHubFileCommands(
				await fs.readFile(githubStateFile, "utf8"),
			);
			const postEnv: Record<string, string> = {
				...process.env,
				RUNNER_TEMP: runnerTemp,
			};
			for (const [key, value] of Object.entries(stateEnv)) {
				postEnv[`STATE_${key}`] = value;
			}

			await execFileAsync(process.execPath, [path.join(distDirectory, "post.js")], {
				env: postEnv,
			});

			assert.equal(revoked, true);
			await assert.rejects(() => fs.stat(writtenFile));
		} finally {
			await mockServer.close();
			await fs.rm(sandbox, { recursive: true, force: true });
		}
	});
});

function parseGitHubFileCommands(content: string): Record<string, string> {
	const result: Record<string, string> = {};
	const lines = content.split(/\r?\n/);
	let index = 0;
	while (index < lines.length) {
		const line = lines[index] ?? "";
		const delimiterIndex = line.indexOf("<<");
		if (delimiterIndex > 0) {
			const key = line.slice(0, delimiterIndex);
			const delimiter = line.slice(delimiterIndex + 2);
			const valueLines: string[] = [];
			index++;
			while (index < lines.length && lines[index] !== delimiter) {
				valueLines.push(lines[index] ?? "");
				index++;
			}
			result[key] = valueLines.join("\n");
		}
		index++;
	}
	return result;
}
