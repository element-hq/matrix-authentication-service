// Copyright 2026 Element Creations Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

// @vitest-environment happy-dom

import { expect, it } from "vitest";

import cspSource from "../../../../crates/handlers/src/csp.rs?raw";

it("allows the stylesheet vaul injects in the account app CSP", async () => {
  await import("vaul");

  const styles = document.head.querySelectorAll("style");
  expect(styles).toHaveLength(1);

  const css = new TextEncoder().encode(styles[0].textContent ?? "");
  const digest = await crypto.subtle.digest("SHA-256", css);
  const hash = btoa(String.fromCharCode(...new Uint8Array(digest)));

  expect(
    cspSource,
    `replace the first hash in VAUL_STYLE_HASHES in crates/handlers/src/csp.rs with 'sha256-${hash}'`,
  ).toContain(`'sha256-${hash}'`);
});
