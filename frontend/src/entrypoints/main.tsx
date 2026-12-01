// Copyright 2025, 2026 Element Creations Ltd.
// Copyright 2024, 2025 New Vector Ltd.
// Copyright 2022-2024 The Matrix.org Foundation C.I.C.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Matches, RouterContextProvider } from "@tanstack/react-router";
import { Suspense } from "react";
import * as v from "valibot";
import LoadingScreen from "../components/LoadingScreen";
import { setGraphqlEndpoint } from "../graphql";
import { makeRouter } from "../router";
import { AppTitle } from "../utils/documentTitle";
import { mountIsland } from "../utils/mountIsland";
import "./vendor.css";
import "./shared.css";

const schema = v.object({
  root: v.optional(v.string(), "/"),
  graphqlEndpoint: v.optional(v.string(), "/graphql"),
  serviceName: v.string(),
});

const queryClient = new QueryClient({
  defaultOptions: {
    mutations: {
      throwOnError: true,
    },
  },
});

void mountIsland({
  id: "root",
  schema,
  render: (config) => {
    setGraphqlEndpoint(config.graphqlEndpoint);

    return (
      <QueryClientProvider client={queryClient}>
        {/* The router lazy-loads its routes, so it needs a boundary of its own */}
        <Suspense fallback={<LoadingScreen />}>
          <RouterContextProvider router={makeRouter(config.root, queryClient)}>
            <AppTitle serviceName={config.serviceName} />
            <Matches />
          </RouterContextProvider>
        </Suspense>
      </QueryClientProvider>
    );
  },
});
