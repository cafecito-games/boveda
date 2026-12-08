// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import { defaultCoreAdapter, runMain } from "./main.ts";

runMain().catch((error: unknown) => {
	const message = error instanceof Error ? error.message : String(error);
	defaultCoreAdapter.setFailed(message);
});
