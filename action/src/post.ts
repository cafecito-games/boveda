// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import { BovedaAPIError, BovedaClient, type BovedaClientOptions } from "./client.ts";
import { parsePostState } from "./config.ts";
import { type CoreAdapter, defaultCoreAdapter } from "./main.ts";
import { removeWrittenFiles } from "./secrets.ts";

export interface PostDependencies {
	core?: CoreAdapter;
	env?: NodeJS.ProcessEnv;
	clientOptions?: BovedaClientOptions;
}

export interface PostResult {
	removedFiles: number;
	tokenRevoked: boolean;
}

export async function runPost(
	dependencies: PostDependencies = {},
): Promise<PostResult> {
	const coreAdapter = dependencies.core ?? defaultCoreAdapter;
	const environmentVariables = dependencies.env ?? process.env;

	const state = parsePostState((name) => coreAdapter.getState(name));

	if (state.token.length > 0) {
		coreAdapter.setSecret(state.token);
	}

	const removedFiles = await removeWrittenFiles(
		environmentVariables.RUNNER_TEMP ?? "",
		state.writtenFiles,
		(message) => coreAdapter.warning(message),
	);

	if (removedFiles > 0) {
		coreAdapter.info(
			`Removed ${removedFiles} temporary Boveda secret file(s).`,
		);
	}

	let tokenRevoked = false;
	if (state.revokeToken && state.url.length > 0 && state.token.length > 0) {
		try {
			const client = new BovedaClient(state.url, {
				...dependencies.clientOptions,
				allowInsecureHttp: state.allowInsecureHttp,
			});
			await client.revokeToken(state.token);
			tokenRevoked = true;
			coreAdapter.info("Revoked Boveda session token.");
		} catch (error) {
			if (
				error instanceof BovedaAPIError &&
				(error.statusCode === 401 || error.statusCode === 403)
			) {
				coreAdapter.info(
					`Boveda session token was already expired or revoked (HTTP ${error.statusCode}); continuing.`,
				);
			} else {
				const detail = error instanceof Error ? error.message : String(error);
				coreAdapter.warning(
					`Failed to revoke Boveda session token during post cleanup: ${detail}`,
				);
			}
		}
	}

	return {
		removedFiles,
		tokenRevoked,
	};
}
