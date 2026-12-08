// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import * as fs from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import * as path from "node:path";
import type { SecretItem } from "./client.ts";
import { type SecretMasker, validateEnvVarName } from "./config.ts";

const STRICT_BASE64_PATTERN =
	/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function decodeSecretBytes(secret: SecretItem): Buffer {
	const value = secret.value ?? "";
	const encoding = secret.encoding ?? "";

	if (secret.has_value === false && value.length === 0 && secret.byte_length > 0) {
		throw new Error(
			`Secret "${secret.name}" has no value loaded from Boveda.`,
		);
	}

	if (encoding === "" || encoding === "utf8") {
		return Buffer.from(value, "utf8");
	}
	if (encoding === "base64") {
		const compact = value.replace(/[\r\n]/g, "");
		if (compact.length % 4 !== 0 || !STRICT_BASE64_PATTERN.test(compact)) {
			throw new Error(
				`Failed to decode base64 value for secret "${secret.name}".`,
			);
		}
		return Buffer.from(compact, "base64");
	}

	throw new Error(
		`Unsupported secret encoding "${encoding}" for secret "${secret.name}".`,
	);
}

export function maskSecretValue(
	secret: SecretItem,
	decodedBytes: Buffer,
	maskSecret: SecretMasker,
): void {
	const candidates = new Set<string>();

	const addValueAndLines = (value: string): void => {
		if (value.length === 0 || value.includes("\0")) {
			return;
		}
		if (value.trim().length > 0) {
			candidates.add(value);
		}
		for (const line of value.split(/\r?\n/)) {
			if (line.trim().length > 0) {
				candidates.add(line);
			}
		}
	};

	if (secret.value !== undefined) {
		addValueAndLines(secret.value);
	}

	if (decodedBytes.length > 0) {
		const base64Form = decodedBytes.toString("base64");
		if (base64Form.length > 0) {
			candidates.add(base64Form);
		}
		const decodedUtf8 = decodedBytes.toString("utf8");
		if (!decodedUtf8.includes("\0")) {
			addValueAndLines(decodedUtf8);
		}
	}

	for (const candidate of candidates) {
		maskSecret(candidate);
	}
}

export function resolveEnvVarName(
	secretName: string,
	keyMap: Map<string, string>,
	envPrefix: string,
): string {
	const mapped = keyMap.get(secretName);
	const resolved = mapped !== undefined ? mapped : `${envPrefix}${secretName}`;
	validateEnvVarName(`exported environment variable for "${secretName}"`, resolved);
	return resolved;
}

export function resolveEnvExportValue(
	secret: SecretItem,
	decodedBytes: Buffer,
): string {
	const encoding = secret.encoding ?? "";
	if (encoding === "" || encoding === "utf8") {
		return decodedBytes.toString("utf8");
	}
	return secret.value ?? decodedBytes.toString("base64");
}

export async function writeSecretFile(
	runnerTempDirectory: string,
	relativeTarget: string,
	contents: Buffer,
): Promise<string> {
	const trimmedTemp = runnerTempDirectory.trim();
	if (trimmedTemp.length === 0) {
		throw new Error(
			"Cannot write secret files because RUNNER_TEMP is not set.",
		);
	}

	validateRelativeTargetPath(relativeTarget);

	const realTempDirectory = await fs.realpath(trimmedTemp);
	const resolvedTarget = path.resolve(realTempDirectory, relativeTarget);
	assertContainedPath(realTempDirectory, resolvedTarget, relativeTarget);

	const parentDirectory = path.dirname(resolvedTarget);
	await ensureContainedDirectories(realTempDirectory, parentDirectory, relativeTarget);

	const realParentDirectory = await fs.realpath(parentDirectory);
	assertContainedPath(
		realTempDirectory,
		path.join(realParentDirectory, path.basename(resolvedTarget)),
		relativeTarget,
	);

	const finalPath = path.join(realParentDirectory, path.basename(resolvedTarget));

	try {
		const existingStat = await fs.lstat(finalPath);
		if (existingStat.isSymbolicLink() || existingStat.isDirectory()) {
			throw new Error(
				`Refusing to write secret file "${relativeTarget}": target is a symlink or directory.`,
			);
		}
		await fs.unlink(finalPath);
	} catch (error) {
		if (!isErrnoCode(error, "ENOENT")) {
			throw error;
		}
	}

	const openFlags =
		fsConstants.O_WRONLY |
		fsConstants.O_CREAT |
		fsConstants.O_EXCL |
		(typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0);

	const fileHandle = await fs.open(finalPath, openFlags, 0o600);
	try {
		await fileHandle.writeFile(contents);
		await fileHandle.chmod(0o600);
	} finally {
		await fileHandle.close();
	}

	return finalPath;
}

export async function removeWrittenFiles(
	runnerTempDirectory: string,
	filePaths: string[],
	warn: (message: string) => void,
): Promise<number> {
	if (filePaths.length === 0) {
		return 0;
	}

	const trimmedTemp = runnerTempDirectory.trim();
	let realTempDirectory = "";
	if (trimmedTemp.length > 0) {
		try {
			realTempDirectory = await fs.realpath(trimmedTemp);
		} catch {
			realTempDirectory = path.resolve(trimmedTemp);
		}
	}

	let removedCount = 0;
	for (const filePath of filePaths) {
		const trimmedPath = filePath.trim();
		if (trimmedPath.length === 0) {
			continue;
		}
		if (realTempDirectory.length > 0) {
			const resolved = path.resolve(trimmedPath);
			const relative = path.relative(realTempDirectory, resolved);
			if (
				relative.length === 0 ||
				relative.startsWith("..") ||
				path.isAbsolute(relative)
			) {
				warn(
					`Skipping cleanup of "${trimmedPath}" because it is outside RUNNER_TEMP.`,
				);
				continue;
			}
		}

		try {
			await fs.rm(trimmedPath, { force: true });
			removedCount++;
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			warn(`Failed to remove temporary secret file "${trimmedPath}": ${message}`);
		}
	}

	return removedCount;
}

function validateRelativeTargetPath(relativeTarget: string): void {
	const trimmed = relativeTarget.trim();
	if (trimmed.length === 0) {
		throw new Error("write-files target path must not be empty.");
	}
	if (trimmed.includes("\0")) {
		throw new Error("write-files target path must not contain NUL bytes.");
	}
	if (
		path.isAbsolute(trimmed) ||
		trimmed.startsWith("/") ||
		trimmed.startsWith("\\") ||
		/^[A-Za-z]:/.test(trimmed)
	) {
		throw new Error(
			`write-files target "${relativeTarget}" must be a relative path inside RUNNER_TEMP.`,
		);
	}
	const segments = trimmed.split(/[\\/]+/);
	for (const segment of segments) {
		if (segment === "..") {
			throw new Error(
				`write-files target "${relativeTarget}" escapes RUNNER_TEMP.`,
			);
		}
	}
}

function assertContainedPath(
	baseDirectory: string,
	targetPath: string,
	originalTarget: string,
): void {
	const relative = path.relative(baseDirectory, targetPath);
	if (
		relative.length === 0 ||
		relative.startsWith("..") ||
		path.isAbsolute(relative)
	) {
		throw new Error(
			`write-files target "${originalTarget}" escapes RUNNER_TEMP.`,
		);
	}
}

async function ensureContainedDirectories(
	realTempDirectory: string,
	parentDirectory: string,
	originalTarget: string,
): Promise<void> {
	const relativeParent = path.relative(realTempDirectory, parentDirectory);
	if (relativeParent.length === 0) {
		return;
	}
	if (relativeParent.startsWith("..") || path.isAbsolute(relativeParent)) {
		throw new Error(
			`write-files target "${originalTarget}" escapes RUNNER_TEMP.`,
		);
	}

	let current = realTempDirectory;
	for (const segment of relativeParent.split(path.sep)) {
		if (segment.length === 0 || segment === ".") {
			continue;
		}
		current = path.join(current, segment);
		try {
			const stats = await fs.lstat(current);
			if (stats.isSymbolicLink()) {
				throw new Error(
					`write-files target "${originalTarget}" traverses a symbolic link.`,
				);
			}
			if (!stats.isDirectory()) {
				throw new Error(
					`write-files target "${originalTarget}" has a non-directory path component.`,
				);
			}
		} catch (error) {
			if (!isErrnoCode(error, "ENOENT")) {
				throw error;
			}
			await fs.mkdir(current, { mode: 0o700 });
		}
	}
}

function isErrnoCode(error: unknown, code: string): boolean {
	return (
		typeof error === "object" &&
		error !== null &&
		"code" in error &&
		(error as { code?: unknown }).code === code
	);
}
