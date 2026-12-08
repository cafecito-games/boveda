// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import { defaultCoreAdapter } from "./main.ts";
import { runPost } from "./post.ts";

runPost().catch((error: unknown) => {
	const message = error instanceof Error ? error.message : String(error);
	defaultCoreAdapter.warning(
		`Unexpected error during Boveda post cleanup: ${message}`,
	);
});
