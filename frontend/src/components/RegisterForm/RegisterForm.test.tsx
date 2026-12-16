// Copyright 2026 Element Creations Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

// @vitest-environment happy-dom

import { screen } from "@testing-library/react";
import { beforeAll, describe, expect, it } from "vitest";
import { mockLocale } from "../../test-utils/mockLocale";
import render from "../../test-utils/render";
import { PasswordRegisterForm, ProvidersOnly } from "./RegisterForm";

const providers = [
  {
    name: "Upstream",
    brand: null,
    href: "/upstream/authorize/01J?kind=continue_authorization_grant&id=01K",
  },
];

describe("<PasswordRegisterForm />", () => {
  beforeAll(() => mockLocale());

  it("links to the providers", () => {
    render(
      <PasswordRegisterForm
        csrfToken="token"
        serverName="example.com"
        emailRequired={false}
        minimumPasswordComplexity={0}
        formErrors={[]}
        fields={{}}
        providers={providers}
        loginLink="/login"
      />,
    );

    const link = screen.getByRole("link", { name: /Upstream/ });
    expect(link.getAttribute("href")).toBe(providers[0].href);
  });
});

describe("<ProvidersOnly />", () => {
  beforeAll(() => mockLocale());

  it("links to the providers outside of any form", () => {
    render(<ProvidersOnly providers={providers} loginLink="/login" />);

    const link = screen.getByRole("link", { name: /Upstream/ });
    expect(link.getAttribute("href")).toBe(providers[0].href);
    expect(link.closest("form")).toBeNull();
  });
});
