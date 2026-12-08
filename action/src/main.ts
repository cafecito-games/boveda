// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import * as core from "@actions/core";
import {
	BovedaClient,
	type BovedaClientOptions,
	type SecretItem,
	type TokenResponse,
} from "./client.ts";
import {
	type ActionConfig,
	STATE_KEY_ALLOW_INSECURE_HTTP,
	STATE_KEY_REVOKE_TOKEN,
	STATE_KEY_TOKEN,
	STATE_KEY_URL,
	STATE_KEY_WRITTEN_FILES,
	parseActionConfig,
} from "./config.ts";
import {
	decodeSecretBytes,
	maskSecretValue,
	resolveEnvExportValue,
	resolveEnvVarName,
	writeSecretFile,
} from "./secrets.ts";

export interface CoreAdapter {
	getInput(name: string): string;
	getState(name: string): string;
	saveState(name: string, value: string): void;
	setSecret(value: string): void;
	exportVariable(name: string, value: string): void;
	setOutput(name: string, value: string): void;
	getIDToken(audience?: string): Promise<string>;
	info(message: string): void;
	warning(message: string): void;
	setFailed(message: string): void;
}

export interface MainDependencies {
	core?: CoreAdapter;
	env?: NodeJS.ProcessEnv;
	clientOptions?: BovedaClientOptions;
}

export interface MainResult {
	secretCount: number;
	exportedKeys: string[];
	writtenFiles: Record<string, string>;
}

export const defaultCoreAdapter: CoreAdapter = {
	getInput: (name: string) => core.getInput(name),
	getState: (name: string) => core.getState(name),
	saveState: (name: string, value: string) => core.saveState(name, value),
	setSecret: (value: string) => core.setSecret(value),
	exportVariable: (name: string, value: string) => core.exportVariable(name, value),
	setOutput: (name: string, value: string) => core.setOutput(name, value),
	getIDToken: (audience?: string) => core.getIDToken(audience),
	info: (message: string) => core.info(message),
	warning: (message: string) => core.warning(message),
	setFailed: (message: string) => core.setFailed(message),
};

export async function runMain(
	dependencies: MainDependencies = {},
): Promise<MainResult> {
	const coreAdapter = dependencies.core ?? defaultCoreAdapter;
	const environmentVariables = dependencies.env ?? process.env;

	const config = parseActionConfig(
		(name) => coreAdapter.getInput(name),
		(value) => coreAdapter.setSecret(value),
	);

	coreAdapter.saveState(STATE_KEY_URL, config.url);
	coreAdapter.saveState(STATE_KEY_REVOKE_TOKEN, String(config.revokeToken));
	coreAdapter.saveState(
		STATE_KEY_ALLOW_INSECURE_HTTP,
		String(config.allowInsecureHttp),
	);

	const client = new BovedaClient(config.url, {
		...dependencies.clientOptions,
		allowInsecureHttp: config.allowInsecureHttp,
	});

	const tokenResponse = await authenticate(client, config, coreAdapter);
	coreAdapter.setSecret(tokenResponse.access_token);
	coreAdapter.saveState(STATE_KEY_TOKEN, tokenResponse.access_token);

	const fetchedSecrets = await fetchSecrets(
		client,
		tokenResponse.access_token,
		config,
	);

	const decodedSecrets = fetchedSecrets.map((secret) => {
		const decodedBytes = decodeSecretBytes(secret);
		maskSecretValue(secret, decodedBytes, (value) =>
			coreAdapter.setSecret(value),
		);
		return { secret, decodedBytes };
	});

	const secretsByName = new Map<
		string,
		Array<{ secret: SecretItem; decodedBytes: Buffer }>
	>();
	for (const entry of decodedSecrets) {
		const existing = secretsByName.get(entry.secret.name);
		if (existing) {
			existing.push(entry);
		} else {
			secretsByName.set(entry.secret.name, [entry]);
		}
	}

	const writtenFilesBySecret: Record<string, string> = {};
	const writtenFilePaths: string[] = [];

	if (config.writeFiles.size > 0) {
		const runnerTempDirectory = environmentVariables.RUNNER_TEMP ?? "";
		for (const [secretName, relativeTarget] of config.writeFiles) {
			const matches = secretsByName.get(secretName);
			if (!matches || matches.length === 0) {
				throw new Error(
					`write-files references secret "${secretName}", which was not found in fetched secrets.`,
				);
			}
			if (matches.length > 1) {
				throw new Error(
					`write-files references secret "${secretName}", which matched multiple secrets across folders; narrow 'path' or disable 'recursive'.`,
				);
			}
			const match = matches[0];
			if (!match) {
				throw new Error(`write-files secret "${secretName}" is unavailable.`);
			}

			const writtenPath = await writeSecretFile(
				runnerTempDirectory,
				relativeTarget,
				match.decodedBytes,
			);
			writtenFilesBySecret[secretName] = writtenPath;
			writtenFilePaths.push(writtenPath);
			coreAdapter.saveState(
				STATE_KEY_WRITTEN_FILES,
				JSON.stringify(writtenFilePaths),
			);
		}
	}

	const exportedKeys: string[] = [];
	const exportedKeySet = new Set<string>();

	if (config.exportEnv) {
		for (const { secret, decodedBytes } of decodedSecrets) {
			const envVarName = resolveEnvVarName(
				secret.name,
				config.keyMap,
				config.envPrefix,
			);
			if (exportedKeySet.has(envVarName)) {
				throw new Error(
					`Multiple fetched secrets map to the same environment variable "${envVarName}". Use 'key-map' or narrow 'path' to avoid collisions.`,
				);
			}
			const envValue = resolveEnvExportValue(secret, decodedBytes);
			coreAdapter.exportVariable(envVarName, envValue);
			exportedKeySet.add(envVarName);
			exportedKeys.push(envVarName);
		}
	}

	if (config.exportToken) {
		if (exportedKeySet.has("BOVEDA_TOKEN")) {
			throw new Error(
				"Cannot export 'BOVEDA_TOKEN' because a fetched secret already exported that environment variable.",
			);
		}
		coreAdapter.exportVariable("BOVEDA_TOKEN", tokenResponse.access_token);
		exportedKeySet.add("BOVEDA_TOKEN");
		exportedKeys.push("BOVEDA_TOKEN");
	}

	coreAdapter.setOutput("secret-count", String(decodedSecrets.length));
	coreAdapter.setOutput("exported-keys", JSON.stringify(exportedKeys));
	coreAdapter.setOutput("written-files", JSON.stringify(writtenFilesBySecret));

	coreAdapter.info(
		`Fetched ${decodedSecrets.length} secret(s) from ${config.project}/${config.environment} (${config.path}); exported ${exportedKeys.length} environment variable(s), wrote ${writtenFilePaths.length} file(s).`,
	);

	return {
		secretCount: decodedSecrets.length,
		exportedKeys,
		writtenFiles: writtenFilesBySecret,
	};
}

async function authenticate(
	client: BovedaClient,
	config: ActionConfig,
	coreAdapter: CoreAdapter,
): Promise<TokenResponse> {
	if (config.auth.mode === "universal") {
		return client.loginUniversal(config.auth.clientId, config.auth.clientSecret);
	}

	let oidcToken: string;
	try {
		oidcToken = await coreAdapter.getIDToken(config.auth.audience);
	} catch (error) {
		const detail = error instanceof Error ? error.message : String(error);
		throw new Error(
			`Failed to obtain GitHub Actions OIDC ID token (ensure your workflow job grants "permissions: id-token: write"): ${detail}`,
		);
	}

	const trimmedJwt = oidcToken.trim();
	if (trimmedJwt.length === 0) {
		throw new Error(
			'GitHub Actions returned an empty OIDC ID token (ensure your workflow job grants "permissions: id-token: write").',
		);
	}
	coreAdapter.setSecret(trimmedJwt);

	return client.loginOIDC(config.auth.identityId, trimmedJwt);
}

async function fetchSecrets(
	client: BovedaClient,
	accessToken: string,
	config: ActionConfig,
): Promise<SecretItem[]> {
	if (config.secrets.length === 0) {
		const listed = await client.listSecrets(
			accessToken,
			config.project,
			config.environment,
			config.path,
			config.recursive,
		);
		return listed.secrets ?? [];
	}

	if (!config.recursive) {
		const results: SecretItem[] = [];
		for (const secretName of config.secrets) {
			const item = await client.getSecret(
				accessToken,
				config.project,
				config.environment,
				config.path,
				secretName,
			);
			results.push(item);
		}
		return results;
	}

	const listed = await client.listSecrets(
		accessToken,
		config.project,
		config.environment,
		config.path,
		true,
	);
	const requestedSet = new Set(config.secrets);
	const matched = (listed.secrets ?? []).filter((item) =>
		requestedSet.has(item.name),
	);
	const foundNames = new Set(matched.map((item) => item.name));
	const missingNames = config.secrets.filter((name) => !foundNames.has(name));
	if (missingNames.length > 0) {
		throw new Error(
			`Requested secret(s) not found under ${config.project}/${config.environment}${config.path}: ${missingNames.join(", ")}.`,
		);
	}
	return matched;
}
