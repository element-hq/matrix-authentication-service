// Copyright 2026 Element Creations Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

// @vitest-environment happy-dom

import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { RemoveScrollBar } from "./removeScrollBar";

describe("<RemoveScrollBar />", () => {
  it("counts nested locks and clears them once all are gone", () => {
    const body = document.body;
    const outer = render(<RemoveScrollBar />);
    expect(body.getAttribute("data-scroll-locked")).toBe("1");

    const inner = render(<RemoveScrollBar />);
    expect(body.getAttribute("data-scroll-locked")).toBe("2");

    inner.unmount();
    expect(body.getAttribute("data-scroll-locked")).toBe("1");

    outer.unmount();
    expect(body.hasAttribute("data-scroll-locked")).toBe(false);
    expect(body.style.getPropertyValue("--removed-body-scroll-bar-size")).toBe(
      "",
    );
  });
});
