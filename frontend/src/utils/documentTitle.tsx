// Copyright 2026 Element Creations Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

import { useMatches } from "@tanstack/react-router";
import type { TFunction } from "i18next";
import { useLayoutEffect } from "react";
import { useTranslation } from "react-i18next";

declare module "@tanstack/react-router" {
  interface StaticDataRouteOption {
    title?: (t: TFunction) => string;
  }
}

/**
 * Sets the document title from the matched routes, from the deepest route up
 * to the service name, e.g. "Sessions • Your account • example.com".
 *
 * A route that failed or wasn't found replaces its own title and those of its
 * children, so a broken page doesn't keep the title of the page the user was
 * trying to reach. This only covers errors and not-found results from route
 * loading: a component that throws while rendering is caught by its route's
 * boundary without changing the match status, so the page keeps its title.
 *
 * This needs to be rendered inside a `RouterContextProvider`, next to the
 * `<Matches />`, so that it's the only `<title>` in the app.
 */
export const AppTitle: React.FC<{ serviceName: string }> = ({
  serviceName,
}) => {
  const { t } = useTranslation();
  const matches = useMatches();

  // The server-rendered <title> stays until React renders one, so that the
  // page still has a title if the app fails to load. Once React hoists its own
  // <title> into <head>, the static one would shadow it, so it's taken out and
  // put back if this unmounts.
  useLayoutEffect(() => {
    const title = document.querySelector("title[data-static]");
    title?.remove();
    return () => {
      if (title) document.head.prepend(title);
    };
  }, []);

  const parts: string[] = [];
  for (const match of matches) {
    if (match.status === "error") {
      parts.push(t("frontend.error.title"));
      break;
    }
    if (match.status === "notFound" || match._notFound) {
      parts.push(t("frontend.page_titles.not_found"));
      break;
    }
    const title = match.staticData.title?.(t);
    if (title) parts.push(title);
  }

  return <title>{[...parts.reverse(), serviceName].join(" • ")}</title>;
};
