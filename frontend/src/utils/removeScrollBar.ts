// Copyright 2026 Element Creations Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

// Replaces `react-remove-scroll-bar` through an alias in vite.config.ts, as
// the package injects a <style> element, which the CSP blocks. This exports
// the same names, and relies on CSS defined in shared.css instead.

import { useLayoutEffect } from "react";

const lockAttribute = "data-scroll-locked";
const gapVariable = "--removed-body-scroll-bar-size";

export const zeroRightClassName = "right-scroll-bar-position";
export const fullWidthClassName = "width-before-scroll-bar";

export const RemoveScrollBar: React.FC = () => {
  useLayoutEffect(() => {
    // Several instances can be mounted at once, e.g. a dialog opened from a
    // menu. The `data-scroll-locked` attribute on <body> counts them.
    const body = document.body;
    const locks = Number(body.getAttribute(lockAttribute) ?? 0);
    // The first lock measures the width of the scrollbar, before the CSS
    // hides it, and sets it in a CSS variable on <body>.
    if (locks === 0) {
      const gap = Math.max(
        0,
        window.innerWidth - document.documentElement.clientWidth,
      );
      body.style.setProperty(gapVariable, `${gap}px`);
    }
    body.setAttribute(lockAttribute, String(locks + 1));

    return () => {
      // Decrease the counter, and remove the attribute and the variable with
      // the last instance.
      const remaining = Number(body.getAttribute(lockAttribute)) - 1;
      if (remaining > 0) {
        body.setAttribute(lockAttribute, String(remaining));
      } else {
        body.removeAttribute(lockAttribute);
        body.style.removeProperty(gapVariable);
      }
    };
  }, []);

  return null;
};
