// Copyright 2025, 2026 Element Creations Ltd.
// Copyright 2024, 2025 New Vector Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

import type { KnipConfig } from "knip";

export default {
  entry: [
    "src/entrypoints/*",
    "src/routes/*",
    // Replaces react-remove-scroll-bar through an alias in vite.config.ts
    "src/utils/removeScrollBar.ts",
  ],
  ignore: ["src/gql/*", ".storybook/locales.ts", "i18next.config.ts"],
} satisfies KnipConfig;
