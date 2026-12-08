// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import { normalizeBaseUrl, normalizeFolderPath } from "./config.ts";

export interface TokenResponse {
	access_token: string;
	token_type: string;
	expires_at: string;
	max_expires_at: string;
	identity_id: string;
	identity_name: string;
}

export interface SecretItem {
	project: string;
	environment: string;
	path: string;
	name: string;
	version: number;
	byte_length: number;
	sha256: string;
	created_at: string;
	updated_at: string;
	created_by: string;
	updated_by: string;
	content_type?: string;
	notes?: string;
	value?: string;
	encoding?: string;
	has_value?: boolean;
}

export interface ListSecretsResponse {
	project: string;
	environment: string;
	path: string;
	recursive: boolean;
	secrets: SecretItem[] | null;
}

export interface BovedaErrorPayload {
	code?: string;
	error?: string;
	reason?: string;
	request_id?: string;
}

export class BovedaAPIError extends Error {
	readonly statusCode: number;
	readonly method: string;
	readonly path: string;
	readonly code: string;
	readonly apiMessage: string;
	readonly reason: string | undefined;
	readonly requestId: string | undefined;

	constructor(options: {
		statusCode: number;
		method: string;
		path: string;
		code: string;
		apiMessage: string;
		reason?: string;
		requestId?: string;
	}) {
		const parts: string[] = [
			`Boveda API ${options.method} ${options.path} failed with HTTP ${options.statusCode}`,
		];
		if (options.code.length > 0) {
			parts.push(`code=${options.code}`);
		}
		if (options.reason !== undefined && options.reason.length > 0) {
			parts.push(`reason=${options.reason}`);
		}
		if (
			options.apiMessage.length > 0 &&
			options.apiMessage !== options.reason
		) {
			parts.push(options.apiMessage);
		}
		if (options.requestId !== undefined && options.requestId.length > 0) {
			parts.push(`request_id=${options.requestId}`);
		}
		super(parts.join(": "));
		this.name = "BovedaAPIError";
		this.statusCode = options.statusCode;
		this.method = options.method;
		this.path = options.path;
		this.code = options.code;
		this.apiMessage = options.apiMessage;
		this.reason = options.reason;
		this.requestId = options.requestId;
	}
}

export interface BovedaClientOptions {
	allowInsecureHttp?: boolean;
	fetchImplementation?: typeof fetch;
	sleep?: (milliseconds: number) => Promise<void>;
	maxGetAttempts?: number;
	retryBaseDelayMs?: number;
	maxRetryDelayMs?: number;
	requestTimeoutMs?: number;
	userAgent?: string;
}

const DEFAULT_MAX_GET_ATTEMPTS = 4;
const DEFAULT_RETRY_BASE_DELAY_MS = 200;
const DEFAULT_MAX_RETRY_DELAY_MS = 10_000;
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
const DEFAULT_USER_AGENT = "boveda-github-action/1";

export class BovedaClient {
	private readonly baseUrl: string;
	private readonly fetchImplementation: typeof fetch;
	private readonly sleep: (milliseconds: number) => Promise<void>;
	private readonly maxGetAttempts: number;
	private readonly retryBaseDelayMs: number;
	private readonly maxRetryDelayMs: number;
	private readonly requestTimeoutMs: number;
	private readonly userAgent: string;

	constructor(baseUrl: string, options: BovedaClientOptions = {}) {
		this.baseUrl = normalizeBaseUrl(baseUrl, options.allowInsecureHttp ?? false);
		this.fetchImplementation = options.fetchImplementation ?? globalThis.fetch;
		this.sleep =
			options.sleep ??
			((milliseconds: number) =>
				new Promise((resolve) => setTimeout(resolve, milliseconds)));
		this.maxGetAttempts = Math.max(
			1,
			options.maxGetAttempts ?? DEFAULT_MAX_GET_ATTEMPTS,
		);
		this.retryBaseDelayMs = Math.max(
			0,
			options.retryBaseDelayMs ?? DEFAULT_RETRY_BASE_DELAY_MS,
		);
		this.maxRetryDelayMs = Math.max(
			this.retryBaseDelayMs,
			options.maxRetryDelayMs ?? DEFAULT_MAX_RETRY_DELAY_MS,
		);
		this.requestTimeoutMs = Math.max(
			100,
			options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
		);
		this.userAgent = options.userAgent ?? DEFAULT_USER_AGENT;
	}

	async loginOIDC(identityId: string, jwt: string): Promise<TokenResponse> {
		const response = await this.requestJson<TokenResponse>({
			method: "POST",
			path: "/v1/auth/oidc/login",
			body: {
				identity_id: identityId,
				jwt,
			},
		});
		if (!response.access_token || response.access_token.trim().length === 0) {
			throw new Error("Boveda OIDC login returned an empty access_token.");
		}
		return response;
	}

	async loginUniversal(
		clientId: string,
		clientSecret: string,
	): Promise<TokenResponse> {
		const response = await this.requestJson<TokenResponse>({
			method: "POST",
			path: "/v1/auth/universal/login",
			body: {
				client_id: clientId,
				client_secret: clientSecret,
			},
		});
		if (!response.access_token || response.access_token.trim().length === 0) {
			throw new Error(
				"Boveda Universal Auth login returned an empty access_token.",
			);
		}
		return response;
	}

	async revokeToken(accessToken: string): Promise<void> {
		await this.requestJson<void>({
			method: "POST",
			path: "/v1/auth/token/revoke",
			token: accessToken,
			expectEmptyBody: true,
		});
	}

	async listSecrets(
		accessToken: string,
		project: string,
		environment: string,
		folderPath: string,
		recursive: boolean,
	): Promise<ListSecretsResponse> {
		const normalizedPath = normalizeFolderPath(folderPath);
		const endpointPath = `/v1/projects/${encodeURIComponent(project)}/envs/${encodeURIComponent(environment)}/secrets`;
		const query = new URLSearchParams({
			path: normalizedPath,
			recursive: String(recursive),
			include_values: "true",
		});
		const response = await this.requestJson<ListSecretsResponse>({
			method: "GET",
			path: endpointPath,
			query,
			token: accessToken,
		});
		return {
			...response,
			secrets: response.secrets ?? [],
		};
	}

	async getSecret(
		accessToken: string,
		project: string,
		environment: string,
		folderPath: string,
		secretName: string,
	): Promise<SecretItem> {
		const normalizedPath = normalizeFolderPath(folderPath);
		const endpointPath = `/v1/projects/${encodeURIComponent(project)}/envs/${encodeURIComponent(environment)}/secrets/${encodeURIComponent(secretName)}`;
		const query = new URLSearchParams({
			path: normalizedPath,
			version: "latest",
		});
		return this.requestJson<SecretItem>({
			method: "GET",
			path: endpointPath,
			query,
			token: accessToken,
		});
	}

	private async requestJson<T>(options: {
		method: "GET" | "POST";
		path: string;
		query?: URLSearchParams;
		body?: unknown;
		token?: string;
		expectEmptyBody?: boolean;
	}): Promise<T> {
		const queryString = options.query ? options.query.toString() : "";
		const requestUrl =
			queryString.length > 0
				? `${this.baseUrl}${options.path}?${queryString}`
				: `${this.baseUrl}${options.path}`;

		const maxAttempts = options.method === "GET" ? this.maxGetAttempts : 1;
		const serializedBody =
			options.body !== undefined ? JSON.stringify(options.body) : undefined;

		let lastError: unknown;
		for (let attempt = 1; attempt <= maxAttempts; attempt++) {
			const headers: Record<string, string> = {
				Accept: "application/json",
				"User-Agent": this.userAgent,
			};
			if (serializedBody !== undefined) {
				headers["Content-Type"] = "application/json";
			}
			if (options.token !== undefined && options.token.length > 0) {
				headers.Authorization = `Bearer ${options.token}`;
			}

			let response: Response;
			try {
				const requestInit: RequestInit = {
					method: options.method,
					headers,
					signal: AbortSignal.timeout(this.requestTimeoutMs),
				};
				if (serializedBody !== undefined) {
					requestInit.body = serializedBody;
				}
				response = await this.fetchImplementation(requestUrl, requestInit);
			} catch (error) {
				lastError = new Error(
					`Boveda API ${options.method} ${options.path} network error: ${sanitizeErrorMessage(error)}`,
				);
				if (attempt < maxAttempts) {
					await this.sleep(this.computeBackoffMs(attempt));
					continue;
				}
				throw lastError;
			}

			if (response.ok) {
				if (options.expectEmptyBody || response.status === 204) {
					return undefined as T;
				}
				const responseText = await response.text();
				if (responseText.trim().length === 0) {
					return undefined as T;
				}
				try {
					return JSON.parse(responseText) as T;
				} catch {
					throw new Error(
						`Boveda API ${options.method} ${options.path} returned invalid JSON response.`,
					);
				}
			}

			const apiError = await parseApiError(response, options.method, options.path);
			lastError = apiError;

			const shouldRetry =
				options.method === "GET" &&
				attempt < maxAttempts &&
				isRetryableStatus(response.status);
			if (shouldRetry) {
				const retryAfterMs = parseRetryAfterMs(
					response.headers.get("retry-after"),
					this.maxRetryDelayMs,
				);
				const delayMs =
					retryAfterMs !== undefined
						? retryAfterMs
						: this.computeBackoffMs(attempt);
				await this.sleep(delayMs);
				continue;
			}

			throw apiError;
		}

		throw lastError;
	}

	private computeBackoffMs(attempt: number): number {
		const delay = this.retryBaseDelayMs * 2 ** (attempt - 1);
		return Math.min(delay, this.maxRetryDelayMs);
	}
}

function isRetryableStatus(statusCode: number): boolean {
	return statusCode === 429 || (statusCode >= 500 && statusCode <= 599);
}

export function parseRetryAfterMs(
	headerValue: string | null,
	maxDelayMs: number,
	nowMs: number = Date.now(),
): number | undefined {
	if (headerValue === null) {
		return undefined;
	}
	const trimmed = headerValue.trim();
	if (trimmed.length === 0) {
		return undefined;
	}
	if (/^\d+$/.test(trimmed)) {
		const seconds = Number.parseInt(trimmed, 10);
		return Math.min(Math.max(0, seconds * 1000), maxDelayMs);
	}
	const parsedTimestamp = Date.parse(trimmed);
	if (!Number.isNaN(parsedTimestamp)) {
		return Math.min(Math.max(0, parsedTimestamp - nowMs), maxDelayMs);
	}
	return undefined;
}

async function parseApiError(
	response: Response,
	method: string,
	path: string,
): Promise<BovedaAPIError> {
	let code = "";
	let apiMessage = response.statusText || `HTTP ${response.status}`;
	let reason: string | undefined;
	let requestId: string | undefined;

	const contentType = response.headers.get("content-type") ?? "";
	if (contentType.toLowerCase().includes("json")) {
		try {
			const parsed = (await response.json()) as BovedaErrorPayload;
			if (typeof parsed.code === "string") {
				code = parsed.code;
			}
			if (typeof parsed.error === "string" && parsed.error.length > 0) {
				apiMessage = parsed.error;
			}
			if (typeof parsed.reason === "string" && parsed.reason.length > 0) {
				reason = parsed.reason;
			}
			if (
				typeof parsed.request_id === "string" &&
				parsed.request_id.length > 0
			) {
				requestId = parsed.request_id;
			}
		} catch {
			// Fall back to statusText without echoing arbitrary response bodies.
		}
	}

	const errorOptions: {
		statusCode: number;
		method: string;
		path: string;
		code: string;
		apiMessage: string;
		reason?: string;
		requestId?: string;
	} = {
		statusCode: response.status,
		method,
		path,
		code,
		apiMessage,
	};
	if (reason !== undefined) {
		errorOptions.reason = reason;
	}
	if (requestId !== undefined) {
		errorOptions.requestId = requestId;
	}
	return new BovedaAPIError(errorOptions);
}

function sanitizeErrorMessage(error: unknown): string {
	if (error instanceof Error) {
		return error.message;
	}
	return "request failed";
}
