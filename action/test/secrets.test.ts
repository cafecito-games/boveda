// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import * as assert from "node:assert/strict";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import type { SecretItem } from "../src/client.ts";
import {
	decodeSecretBytes,
	maskSecretValue,
	removeWrittenFiles,
	resolveEnvVarName,
	writeSecretFile,
} from "../src/secrets.ts";

function makeSecret(overrides: Partial<SecretItem>): SecretItem {
	return {
		project: "app",
		environment: "prod",
		path: "/",
		name: "sample",
		version: 1,
		byte_length: 5,
		sha256: "deadbeef",
		created_at: "2026-01-15T12:00:00Z",
		updated_at: "2026-01-15T12:00:00Z",
		created_by: "ci",
		updated_by: "ci",
		value: "hello",
		encoding: "utf8",
		has_value: true,
		...overrides,
	};
}

describe("secret decoding, masking, naming, and secure file writing", () => {
	it("decodes UTF-8 and base64 secrets matching sdk/go semantics", () => {
		const utf8Secret = makeSecret({
			value: "line1\nline2  \n",
			encoding: "utf8",
			byte_length: 14,
		});
		assert.equal(decodeSecretBytes(utf8Secret).toString("utf8"), "line1\nline2  \n");

		const defaultEncoding = makeSecret({
			value: "plain",
			encoding: "",
			byte_length: 5,
		});
		assert.equal(decodeSecretBytes(defaultEncoding).toString("utf8"), "plain");

		const rawBinary = Buffer.from([0x00, 0xff, 0x10, 0x20, 0xfe]);
		const base64Secret = makeSecret({
			value: rawBinary.toString("base64"),
			encoding: "base64",
			byte_length: rawBinary.length,
		});
		assert.deepEqual(decodeSecretBytes(base64Secret), rawBinary);

		assert.throws(
			() =>
				decodeSecretBytes(
					makeSecret({ value: "!!!not-base64!!!", encoding: "base64" }),
				),
			/base64/,
		);
		assert.throws(
			() => decodeSecretBytes(makeSecret({ encoding: "hex" })),
			/unsupported secret encoding/i,
		);
		assert.throws(
			() =>
				decodeSecretBytes(
					makeSecret({ value: "", has_value: false, byte_length: 10 }),
				),
			/no value loaded/i,
		);
	});

	it("masks multiline PEM secrets line-by-line plus full and base64 forms", () => {
		const pemKey = [
			"-----BEGIN PRIVATE KEY-----",
			"MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgLineOneSecret",
			"",
			"oAoGCCqGSM49AwEHoUQDQgAELineTwoSecretMaterialHere1234567890",
			"-----END PRIVATE KEY-----",
			"",
		].join("\n");

		const secret = makeSecret({
			name: "apple_p8",
			value: pemKey,
			encoding: "utf8",
			byte_length: Buffer.byteLength(pemKey),
		});
		const decoded = decodeSecretBytes(secret);
		const masked: string[] = [];
		maskSecretValue(secret, decoded, (value) => masked.push(value));

		assert.ok(masked.includes(pemKey));
		assert.ok(masked.includes("-----BEGIN PRIVATE KEY-----"));
		assert.ok(
			masked.includes(
				"MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgLineOneSecret",
			),
		);
		assert.ok(
			masked.includes(
				"oAoGCCqGSM49AwEHoUQDQgAELineTwoSecretMaterialHere1234567890",
			),
		);
		assert.ok(masked.includes("-----END PRIVATE KEY-----"));
		assert.ok(masked.includes(decoded.toString("base64")));
		assert.ok(!masked.includes(""));
	});

	it("masks both base64 wire form and decoded UTF-8 lines for base64 secrets", () => {
		const decodedText = "first-secret-line\nsecond-secret-line";
		const encoded = Buffer.from(decodedText, "utf8").toString("base64");
		const secret = makeSecret({
			name: "encoded_text",
			value: encoded,
			encoding: "base64",
			byte_length: decodedText.length,
		});
		const decoded = decodeSecretBytes(secret);
		const masked: string[] = [];
		maskSecretValue(secret, decoded, (value) => masked.push(value));

		assert.ok(masked.includes(encoded));
		assert.ok(masked.includes(decodedText));
		assert.ok(masked.includes("first-secret-line"));
		assert.ok(masked.includes("second-secret-line"));
	});

	it("resolves env var names with key-map precedence over env-prefix", () => {
		const keyMap = new Map<string, string>([["apple_p8", "APP_STORE_CONNECT_KEY"]]);
		assert.equal(resolveEnvVarName("apple_p8", keyMap, "BOVEDA_"), "APP_STORE_CONNECT_KEY");
		assert.equal(resolveEnvVarName("db_url", keyMap, "BOVEDA_"), "BOVEDA_db_url");
		assert.equal(resolveEnvVarName("db_url", keyMap, ""), "db_url");
	});

	it("writes mode-0600 files inside RUNNER_TEMP and rejects path traversal and symlinks", async () => {
		const sandbox = await fs.mkdtemp(path.join(os.tmpdir(), "boveda-action-test-"));
		const runnerTemp = path.join(sandbox, "runner-temp");
		const outsideDirectory = path.join(sandbox, "outside");
		await fs.mkdir(runnerTemp, { recursive: true });
		await fs.mkdir(outsideDirectory, { recursive: true });

		try {
			const payload = Buffer.from([0x30, 0x82, 0x01, 0x0a, 0x00, 0xff]);
			const writtenPath = await writeSecretFile(
				runnerTemp,
				"certs/signing.p12",
				payload,
			);
			const realRunnerTemp = await fs.realpath(runnerTemp);
			assert.equal(writtenPath, path.join(realRunnerTemp, "certs", "signing.p12"));

			const diskBytes = await fs.readFile(writtenPath);
			assert.deepEqual(diskBytes, payload);

			const fileStat = await fs.stat(writtenPath);
			assert.equal(fileStat.mode & 0o777, 0o600);

			// Path traversal attempts must be rejected.
			await assert.rejects(
				() => writeSecretFile(runnerTemp, "../outside/evil.key", payload),
				/escapes RUNNER_TEMP/,
			);
			await assert.rejects(
				() => writeSecretFile(runnerTemp, "certs/../../outside/evil.key", payload),
				/escapes RUNNER_TEMP/,
			);
			await assert.rejects(
				() => writeSecretFile(runnerTemp, "/tmp/absolute.key", payload),
				/must be a relative path/,
			);
			await assert.rejects(
				() => writeSecretFile("", "valid.key", payload),
				/RUNNER_TEMP is not set/,
			);

			// Symlink escape inside RUNNER_TEMP must be rejected.
			const symlinkDir = path.join(runnerTemp, "link-out");
			await fs.symlink(outsideDirectory, symlinkDir);
			await assert.rejects(
				() => writeSecretFile(runnerTemp, "link-out/escaped.key", payload),
				/symbolic link/,
			);

			const symlinkFile = path.join(runnerTemp, "link-file.key");
			await fs.symlink(path.join(outsideDirectory, "target.key"), symlinkFile);
			await assert.rejects(
				() => writeSecretFile(runnerTemp, "link-file.key", payload),
				/symlink/,
			);

			// Cleanup removes files inside RUNNER_TEMP and skips paths outside it.
			const warnings: string[] = [];
			const outsideFile = path.join(outsideDirectory, "keep.txt");
			await fs.writeFile(outsideFile, "keep");

			const removedCount = await removeWrittenFiles(
				runnerTemp,
				[writtenPath, outsideFile],
				(message) => warnings.push(message),
			);
			assert.equal(removedCount, 1);
			assert.equal(warnings.length, 1);
			assert.match(warnings[0] ?? "", /outside RUNNER_TEMP/);
			await assert.rejects(() => fs.stat(writtenPath));
			assert.equal(await fs.readFile(outsideFile, "utf8"), "keep");
		} finally {
			await fs.rm(sandbox, { recursive: true, force: true });
		}
	});
});
