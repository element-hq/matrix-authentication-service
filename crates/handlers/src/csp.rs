// Copyright 2026 Element Creations Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

//! `Content-Security-Policy` header values.
//!
//! Page policies do not set `form-action`. Chromium and Safari enforce it on
//! every redirect after a form submission, and some forms here redirect to
//! another origin.

use http::{HeaderValue, header::CONTENT_SECURITY_POLICY};
use mas_data_model::{CaptchaService, SiteConfig};
use mas_router::UrlBuilder;
use tower_http::set_header::SetResponseHeaderLayer;
use url::Url;

/// Sets the page policy on responses which have none.
pub fn default_layer(site_config: &SiteConfig) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(CONTENT_SECURITY_POLICY, page(site_config, &NO_SOURCES))
}

/// Sources a page adds to the page policy.
struct Sources<'a> {
    script: &'a [&'a str],
    style: &'a [&'a str],
    connect: &'a [&'a str],
    frame: &'a [&'a str],
}

const NO_SOURCES: Sources<'static> = Sources {
    script: &[],
    style: &[],
    connect: &[],
    frame: &[],
};

// https://developers.google.com/recaptcha/docs/faq#im-using-content-security-policy-csp-on-my-website.-how-can-i-configure-it-to-work-with-recaptcha
// The SDK is loaded from `recaptcha.net`, and falls back to the `google.com`
// origins listed there.
const RECAPTCHA: Sources<'static> = Sources {
    script: &[
        "https://www.recaptcha.net/recaptcha/",
        "https://www.google.com/recaptcha/",
        "https://www.gstatic.com/recaptcha/",
    ],
    style: &[],
    connect: &[
        "https://www.recaptcha.net/recaptcha/",
        "https://www.google.com/recaptcha/",
    ],
    frame: &[
        "https://www.recaptcha.net/recaptcha/",
        "https://www.google.com/recaptcha/",
        "https://recaptcha.google.com/recaptcha/",
    ],
};

// https://developers.cloudflare.com/turnstile/reference/content-security-policy/
const TURNSTILE: Sources<'static> = Sources {
    script: &["https://challenges.cloudflare.com"],
    style: &[],
    connect: &[],
    frame: &["https://challenges.cloudflare.com"],
};

// https://docs.hcaptcha.com/#content-security-policy-settings
// A `*.` source does not match the apex, and the SDK uses both.
const HCAPTCHA_ORIGINS: &[&str] = &["https://hcaptcha.com/", "https://*.hcaptcha.com/"];
const HCAPTCHA: Sources<'static> = Sources {
    script: HCAPTCHA_ORIGINS,
    style: HCAPTCHA_ORIGINS,
    connect: HCAPTCHA_ORIGINS,
    frame: HCAPTCHA_ORIGINS,
};

/// For the registration page, which loads the configured captcha provider.
#[must_use]
pub fn register(site_config: &SiteConfig) -> HeaderValue {
    let sources = match site_config.captcha.as_ref().map(|captcha| captcha.service) {
        None => &NO_SOURCES,
        Some(CaptchaService::RecaptchaV2) => &RECAPTCHA,
        Some(CaptchaService::CloudflareTurnstile) => &TURNSTILE,
        Some(CaptchaService::HCaptcha) => &HCAPTCHA,
    };

    page(site_config, sources)
}

/// Hashes of the `<style>` element `vaul` injects on load: its stylesheet, and
/// the empty string, as it is appended before being filled.
/// `frontend/src/components/Dialog/vaul.test.ts` checks the first one.
/// `vaul` should get replaced: <https://github.com/element-hq/compound/issues/427>
const VAUL_STYLE_HASHES: &[&str] = &[
    "'sha256-YIjArHm2rkb5J7hX9lUM1bnQ3Kp61MTfluMGkuyKwDw='",
    "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='",
];

/// For the account SPA shell, which can frame the plan management page.
#[must_use]
pub fn app(site_config: &SiteConfig, url_builder: &UrlBuilder) -> HeaderValue {
    let base = url_builder.http_base();
    let plan = site_config
        .plan_management_iframe_uri
        .as_deref()
        .and_then(|uri| base.join(uri).ok())
        .and_then(|url| host_source(&url));
    let plan = plan.as_deref();

    page(
        site_config,
        &Sources {
            script: &[],
            style: VAUL_STYLE_HASHES,
            connect: &[],
            frame: plan.as_slice(),
        },
    )
}

/// The policy of every HTML page, with `sources` added.
/// `img-src data:` is for the images inlined in the account page and Swagger
/// UI bundles, `https:` for client logos when they are shown. `worker-src`
/// falls back to `script-src`, not to `default-src`.
fn page(site_config: &SiteConfig, sources: &Sources<'_>) -> HeaderValue {
    let img_src = if site_config.show_client_logos {
        "'self' data: https:"
    } else {
        "'self' data:"
    };
    let frame_src = Some(sources.frame)
        .filter(|frame| !frame.is_empty())
        .map_or_default(|frame| format!("; frame-src{}", extra(frame)));

    header(format!(
        "default-src 'none'; script-src 'self'{script}; style-src 'self'{style}; img-src {img_src}; font-src 'self'; connect-src 'self'{connect}{frame_src}; worker-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        script = extra(sources.script),
        style = extra(sources.style),
        connect = extra(sources.connect),
    ))
}

/// The origin of a URL as a CSP host-source. A URL host may hold `;` or `,`,
/// which end a directive or a policy, so a host with anything but
/// `[A-Za-z0-9.-]` gives no source.
fn host_source(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let expressible = matches!(url.scheme(), "http" | "https")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');

    expressible.then(|| url.origin().ascii_serialization())
}

fn extra(sources: &[&str]) -> String {
    sources.iter().flat_map(|source| [" ", source]).collect()
}

fn header(policy: String) -> HeaderValue {
    HeaderValue::try_from(policy).expect("policy is a valid header value")
}

#[cfg(test)]
mod tests {
    use mas_data_model::CaptchaConfig;

    use super::*;
    use crate::test_utils::{csp_directive, test_site_config};

    fn url_builder(base: &str) -> UrlBuilder {
        UrlBuilder::new(base.parse().unwrap(), None, None)
    }

    fn with_captcha(service: CaptchaService) -> SiteConfig {
        SiteConfig {
            captcha: Some(CaptchaConfig {
                service,
                site_key: "site".to_owned(),
                secret_key: "secret".to_owned(),
            }),
            ..test_site_config()
        }
    }

    #[test]
    fn test_page() {
        insta::assert_snapshot!(
            page(&test_site_config(), &NO_SOURCES).to_str().unwrap(),
            @"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        );
    }

    #[test]
    fn test_page_without_client_logos() {
        let site_config = SiteConfig {
            show_client_logos: false,
            ..test_site_config()
        };
        // `img-src` has no `https:` source
        insta::assert_snapshot!(
            page(&site_config, &NO_SOURCES).to_str().unwrap(),
            @"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        );
    }

    #[test]
    fn test_register() {
        insta::assert_snapshot!(
            register(&with_captcha(CaptchaService::RecaptchaV2)).to_str().unwrap(),
            @"default-src 'none'; script-src 'self' https://www.recaptcha.net/recaptcha/ https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/; style-src 'self'; img-src 'self' data: https:; font-src 'self'; connect-src 'self' https://www.recaptcha.net/recaptcha/ https://www.google.com/recaptcha/; frame-src https://www.recaptcha.net/recaptcha/ https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/; worker-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        );

        let turnstile = register(&with_captcha(CaptchaService::CloudflareTurnstile));
        assert_eq!(
            csp_directive(&turnstile, "script-src"),
            Some("'self' https://challenges.cloudflare.com")
        );
        assert_eq!(
            csp_directive(&turnstile, "frame-src"),
            Some("https://challenges.cloudflare.com")
        );

        let hcaptcha = register(&with_captcha(CaptchaService::HCaptcha));
        for name in ["script-src", "style-src", "connect-src"] {
            assert_eq!(
                csp_directive(&hcaptcha, name),
                Some("'self' https://hcaptcha.com/ https://*.hcaptcha.com/"),
                "{name}"
            );
        }
        assert_eq!(
            csp_directive(&hcaptcha, "frame-src"),
            Some("https://hcaptcha.com/ https://*.hcaptcha.com/")
        );

        let site_config = test_site_config();
        assert_eq!(register(&site_config), page(&site_config, &NO_SOURCES));
    }

    #[test]
    fn test_app() {
        let url_builder = url_builder("https://example.com/auth/");
        let policy = |uri: Option<&str>| {
            let site_config = SiteConfig {
                plan_management_iframe_uri: uri.map(ToOwned::to_owned),
                ..test_site_config()
            };
            app(&site_config, &url_builder)
        };

        insta::assert_snapshot!(
            policy(None).to_str().unwrap(),
            @"default-src 'none'; script-src 'self'; style-src 'self' 'sha256-YIjArHm2rkb5J7hX9lUM1bnQ3Kp61MTfluMGkuyKwDw=' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; worker-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        );
        assert_eq!(
            csp_directive(&policy(Some("/plan")), "frame-src"),
            Some("https://example.com")
        );
        assert_eq!(
            csp_directive(
                &policy(Some("https://plan.example.org:8443/iframe")),
                "frame-src"
            ),
            Some("https://plan.example.org:8443")
        );
        assert_eq!(
            csp_directive(&policy(Some("data:text/html,hello")), "frame-src"),
            None
        );
    }

    #[test]
    fn test_host_source() {
        let source = |url: &str| host_source(&Url::parse(url).unwrap());

        assert_eq!(
            source("https://example.com/path?query").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            source("http://my-host.example:8080/").as_deref(),
            Some("http://my-host.example:8080")
        );
        assert_eq!(source("https://a;sandbox/"), None);
        assert_eq!(source("https://a,b/"), None);
        assert_eq!(source("ftp://example.com/"), None);
    }
}
