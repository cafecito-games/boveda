// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

export const STATE_KEY_URL = "boveda_url";
export const STATE_KEY_TOKEN = "boveda_token";
export const STATE_KEY_REVOKE_TOKEN = "boveda_revoke_token";
export const STATE_KEY_WRITTEN_FILES = "boveda_written_files";
export const STATE_KEY_ALLOW_INSECURE_HTTP = "boveda_allow_insecure_http";

export type AuthConfig =
	| {
			mode: "oidc";
			identityId: string;
			audience: string;
	  }
	| {
			mode: "universal";
			clientId: string;
			clientSecret: string;
	  };

export interface ActionConfig {
	url: string;
	allowInsecureHttp: boolean;
	auth: AuthConfig;
	project: string;
	environment: string;
	path: string;
	recursive: boolean;
	secrets: string[];
	exportEnv: boolean;
	envPrefix: string;
	keyMap: Map<string, string>;
	writeFiles: Map<string, string>;
	exportToken: boolean;
	revokeToken: boolean;
}

export interface PostState {
	url: string;
	token: string;
	revokeToken: boolean;
	writtenFiles: string[];
	allowInsecureHttp: boolean;
}

export type InputGetter = (name: string) => string;
export type SecretMasker = (value: string) => void;
export type StateGetter = (name: string) => string;

export function parseActionConfig(
	getInput: InputGetter,
	maskSecret: SecretMasker,
): ActionConfig {
	const rawClientSecret = getInput("client-secret");
	if (rawClientSecret.length > 0) {
		maskSecret(rawClientSecret);
		const trimmedSecret = rawClientSecret.trim();
		if (trimmedSecret.length > 0 && trimmedSecret !== rawClientSecret) {
			maskSecret(trimmedSecret);
		}
	}

	const allowInsecureHttp = parseBooleanInput(
		"allow-insecure-http",
		getInput("allow-insecure-http"),
		false,
	);
	const normalizedUrl = normalizeBaseUrl(getInput("url"), allowInsecureHttp);

	const identityId = getInput("identity-id").trim();
	const clientId = getInput("client-id").trim();
	const clientSecret = rawClientSecret.trim();
	const audienceInput = getInput("audience").trim();

	const hasOidc = identityId.length > 0;
	const hasUniversal = clientId.length > 0 || clientSecret.length > 0;

	if (hasOidc && hasUniversal) {
		throw new Error(
			"Ambiguous authentication configuration: provide either 'identity-id' (GitHub OIDC) or 'client-id' and 'client-secret' (Universal Auth), not both.",
		);
	}
	if (!hasOidc && !hasUniversal) {
		throw new Error(
			"Missing authentication configuration: provide 'identity-id' for GitHub OIDC or both 'client-id' and 'client-secret' for Universal Auth.",
		);
	}

	let auth: AuthConfig;
	if (hasOidc) {
		auth = {
			mode: "oidc",
			identityId,
			audience: audienceInput.length > 0 ? audienceInput : normalizedUrl,
		};
	} else {
		if (clientId.length === 0 || clientSecret.length === 0) {
			throw new Error(
				"Incomplete Universal Auth configuration: both 'client-id' and 'client-secret' are required.",
			);
		}
		auth = {
			mode: "universal",
			clientId,
			clientSecret,
		};
	}

	const project = requireNonEmptyInput("project", getInput("project"));
	const environment = requireNonEmptyInput("environment", getInput("environment"));
	const folderPath = normalizeFolderPath(getInput("path"));
	const recursive = parseBooleanInput("recursive", getInput("recursive"), false);
	const secrets = parseSecretSelector(getInput("secrets"));
	const exportEnv = parseBooleanInput("export-env", getInput("export-env"), true);
	const envPrefix = getInput("env-prefix").trim();
	validateEnvNameFragment("env-prefix", envPrefix);
	const keyMap = parseKeyMap(getInput("key-map"));
	const writeFiles = parseWriteFiles(getInput("write-files"));
	const exportToken = parseBooleanInput("export-token", getInput("export-token"), false);
	const revokeToken = parseBooleanInput("revoke-token", getInput("revoke-token"), true);

	return {
		url: normalizedUrl,
		allowInsecureHttp,
		auth,
		project,
		environment,
		path: folderPath,
		recursive,
		secrets,
		exportEnv,
		envPrefix,
		keyMap,
		writeFiles,
		exportToken,
		revokeToken,
	};
}

export function parsePostState(getState: StateGetter): PostState {
	const url = getState(STATE_KEY_URL).trim();
	const token = getState(STATE_KEY_TOKEN).trim();
	const revokeToken = getState(STATE_KEY_REVOKE_TOKEN).trim().toLowerCase() === "true";
	const allowInsecureHttp =
		getState(STATE_KEY_ALLOW_INSECURE_HTTP).trim().toLowerCase() === "true";

	const rawFiles = getState(STATE_KEY_WRITTEN_FILES).trim();
	let writtenFiles: string[] = [];
	if (rawFiles.length > 0) {
		try {
			const parsed: unknown = JSON.parse(rawFiles);
			if (Array.isArray(parsed)) {
				writtenFiles = parsed.filter(
					(entry): entry is string => typeof entry === "string" && entry.length > 0,
				);
			}
		} catch {
			writtenFiles = [];
		}
	}

	return {
		url,
		token,
		revokeToken,
		writtenFiles,
		allowInsecureHttp,
	};
}

export function normalizeBaseUrl(rawUrl: string, allowInsecureHttp: boolean): string {
	const trimmed = rawUrl.trim();
	if (trimmed.length === 0) {
		throw new Error("Input 'url' is required.");
	}

	let parsed: URL;
	try {
		parsed = new URL(trimmed);
	} catch {
		throw new Error(`Input 'url' is not a valid URL: "${trimmed}".`);
	}

	if (parsed.protocol === "https:") {
		// HTTPS is always allowed.
	} else if (parsed.protocol === "http:") {
		if (!allowInsecureHttp) {
			throw new Error(
				"Input 'url' must use https:// unless 'allow-insecure-http: true' is explicitly set.",
			);
		}
	} else {
		throw new Error(
			`Input 'url' uses unsupported scheme "${parsed.protocol}"; expected https://.`,
		);
	}

	if (parsed.username.length > 0 || parsed.password.length > 0) {
		throw new Error("Input 'url' must not embed credentials.");
	}
	if (parsed.search.length > 0 || parsed.hash.length > 0) {
		throw new Error("Input 'url' must not include query parameters or fragments.");
	}

	const normalizedPath = parsed.pathname.replace(/\/+$/, "");
	return `${parsed.origin}${normalizedPath}`;
}

export function normalizeFolderPath(rawPath: string): string {
	const trimmed = rawPath.trim();
	if (trimmed.length === 0 || trimmed === "/") {
		return "/";
	}

	const segments = trimmed.split("/").filter((segment) => segment.length > 0);
	for (const segment of segments) {
		if (segment === "." || segment === "..") {
			throw new Error(
				`Input 'path' contains an invalid path segment "${segment}".`,
			);
		}
	}
	if (segments.length === 0) {
		return "/";
	}
	return `/${segments.join("/")}`;
}

export function parseBooleanInput(
	name: string,
	rawValue: string,
	defaultValue: boolean,
): boolean {
	const trimmed = rawValue.trim().toLowerCase();
	if (trimmed.length === 0) {
		return defaultValue;
	}
	if (trimmed === "true" || trimmed === "1" || trimmed === "yes") {
		return true;
	}
	if (trimmed === "false" || trimmed === "0" || trimmed === "no") {
		return false;
	}
	throw new Error(
		`Input '${name}' must be a boolean ('true' or 'false'), got "${rawValue.trim()}".`,
	);
}

export function parseSecretSelector(rawSelector: string): string[] {
	const results: string[] = [];
	const seen = new Set<string>();
	for (const rawLine of rawSelector.split(/\r?\n/)) {
		const trimmedLine = rawLine.trim();
		if (trimmedLine.length === 0 || trimmedLine.startsWith("#")) {
			continue;
		}
		for (const part of trimmedLine.split(",")) {
			const name = part.trim();
			if (name.length === 0) {
				continue;
			}
			if (!seen.has(name)) {
				seen.add(name);
				results.push(name);
			}
		}
	}
	return results;
}

export function parseKeyMap(rawKeyMap: string): Map<string, string> {
	const entries = parseMultilineMapping("key-map", rawKeyMap);
	for (const [secretName, envName] of entries) {
		validateEnvVarName(`key-map entry for "${secretName}"`, envName);
	}
	return entries;
}

export function parseWriteFiles(rawWriteFiles: string): Map<string, string> {
	return parseMultilineMapping("write-files", rawWriteFiles);
}

function parseMultilineMapping(
	inputName: string,
	rawValue: string,
): Map<string, string> {
	const mapping = new Map<string, string>();
	const lines = rawValue.split(/\r?\n/);
	for (let index = 0; index < lines.length; index++) {
		const rawLine = lines[index] ?? "";
		const trimmed = rawLine.trim();
		if (trimmed.length === 0 || trimmed.startsWith("#")) {
			continue;
		}
		const separatorIndex = trimmed.indexOf(":");
		if (separatorIndex <= 0) {
			throw new Error(
				`Invalid '${inputName}' entry on line ${index + 1}: expected "secret_name: target".`,
			);
		}
		const secretName = trimmed.slice(0, separatorIndex).trim();
		const targetValue = trimmed.slice(separatorIndex + 1).trim();
		if (secretName.length === 0 || targetValue.length === 0) {
			throw new Error(
				`Invalid '${inputName}' entry on line ${index + 1}: both secret name and target value must be non-empty.`,
			);
		}
		if (mapping.has(secretName)) {
			throw new Error(
				`Duplicate '${inputName}' entry for secret "${secretName}".`,
			);
		}
		mapping.set(secretName, targetValue);
	}
	return mapping;
}

function requireNonEmptyInput(name: string, rawValue: string): string {
	const trimmed = rawValue.trim();
	if (trimmed.length === 0) {
		throw new Error(`Input '${name}' is required.`);
	}
	return trimmed;
}

function validateEnvNameFragment(label: string, value: string): void {
	if (value.length === 0) {
		return;
	}
	if (/[=\r\n\0]/.test(value)) {
		throw new Error(
			`Invalid ${label}: must not contain '=', newlines, or NUL characters.`,
		);
	}
}

export function validateEnvVarName(label: string, value: string): void {
	if (value.length === 0) {
		throw new Error(`Invalid ${label}: environment variable name must not be empty.`);
	}
	if (/[=\r\n\0]/.test(value) || /\s/.test(value)) {
		throw new Error(
			`Invalid ${label}: "${value}" is not a valid environment variable name.`,
		);
	}
}
