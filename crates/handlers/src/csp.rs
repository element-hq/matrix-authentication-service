// Copyright 2026 Element Creations Ltd.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

//! `Content-Security-Policy` header values.
//!
//! Chromium and Safari also check the redirects following a form submission
//! against `form-action`. Responses default to `'self'`. A page whose forms
//! lead to a client names it with a [`FormTarget`] response extension.

use axum::response::Response;
use http::{HeaderValue, header::CONTENT_SECURITY_POLICY};
use mas_data_model::{CaptchaService, SiteConfig};
use mas_router::UrlBuilder;
use tower_http::set_header::SetResponseHeaderLayer;
use url::Url;

/// A response extension for a server-rendered page whose forms can lead to
/// this URL, directly or through the redirects following their submission.
#[derive(Debug, Clone)]
pub struct FormTarget(pub Url);

/// Sets the page policy, scoped to the [`FormTarget`] of the response, on
/// responses which have none.
pub fn default_layer(
    site_config: &SiteConfig,
) -> SetResponseHeaderLayer<impl Fn(&Response) -> Option<HeaderValue> + Clone + use<>> {
    let site_config = site_config.clone();
    let policy = page(&site_config, &NO_SOURCES, None);
    SetResponseHeaderLayer::if_not_present(CONTENT_SECURITY_POLICY, move |response: &Response| {
        Some(match response.extensions().get::<FormTarget>() {
            Some(FormTarget(target)) => page(&site_config, &NO_SOURCES, Some(target)),
            None => policy.clone(),
        })
    })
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

    page(site_config, sources, None)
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
        None,
    )
}

/// The policy of every HTML page, with `sources` added.
/// `img-src data:` is for the images inlined in the account page and Swagger
/// UI bundles, `https:` for client logos when they are shown. `worker-src`
/// falls back to `script-src`, not to `default-src`.
fn page(site_config: &SiteConfig, sources: &Sources<'_>, form_target: Option<&Url>) -> HeaderValue {
    let img_src = if site_config.show_client_logos {
        "'self' data: https:"
    } else {
        "'self' data:"
    };
    let frame_src = Some(sources.frame)
        .filter(|frame| !frame.is_empty())
        .map_or_default(|frame| format!("; frame-src{}", extra(frame)));

    header(format!(
        "default-src 'none'; script-src 'self'{script}; style-src 'self'{style}; img-src {img_src}; font-src 'self'; connect-src 'self'{connect}{frame_src}; worker-src 'none'{form_action}; frame-ancestors 'none'; base-uri 'none'",
        script = extra(sources.script),
        style = extra(sources.style),
        connect = extra(sources.connect),
        form_action = form_action(form_target),
    ))
}

/// The `form-action` directive of a page whose forms lead to this origin and,
/// if set, to `target`. Empty if `target` has no host-source, as with the
/// `http://[::1]` redirect URI of a native client, since `'self'` alone would
/// block the redirect there.
fn form_action(target: Option<&Url>) -> String {
    let Some(target) = target else {
        return "; form-action 'self'".to_owned();
    };

    let source = match target.scheme() {
        "http" | "https" => host_source(target),
        scheme => Some(format!("{scheme}:")),
    };

    source.map_or_default(|source| format!("; form-action 'self' {source}"))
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
            page(&test_site_config(), &NO_SOURCES, None).to_str().unwrap(),
            @"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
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
            page(&site_config, &NO_SOURCES, None).to_str().unwrap(),
            @"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        );
    }

    #[test]
    fn test_form_action() {
        let form_action = |target: &str| {
            let target = Url::parse(target).unwrap();
            let policy = page(&test_site_config(), &NO_SOURCES, Some(&target));
            csp_directive(&policy, "form-action").map(ToOwned::to_owned)
        };

        assert_eq!(
            form_action("https://client.example.com:8443/callback?query").as_deref(),
            Some("'self' https://client.example.com:8443")
        );
        assert_eq!(
            form_action("http://127.0.0.1:53124/callback").as_deref(),
            Some("'self' http://127.0.0.1:53124")
        );
        assert_eq!(
            form_action("io.element.app:/callback").as_deref(),
            Some("'self' io.element.app:")
        );
        assert_eq!(form_action("http://[::1]:53124/callback"), None);
    }

    #[test]
    fn test_register() {
        insta::assert_snapshot!(
            register(&with_captcha(CaptchaService::RecaptchaV2)).to_str().unwrap(),
            @"default-src 'none'; script-src 'self' https://www.recaptcha.net/recaptcha/ https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/; style-src 'self'; img-src 'self' data: https:; font-src 'self'; connect-src 'self' https://www.recaptcha.net/recaptcha/ https://www.google.com/recaptcha/; frame-src https://www.recaptcha.net/recaptcha/ https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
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
        assert_eq!(
            register(&site_config),
            page(&site_config, &NO_SOURCES, None)
        );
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
            @"default-src 'none'; script-src 'self'; style-src 'self' 'sha256-YIjArHm2rkb5J7hX9lUM1bnQ3Kp61MTfluMGkuyKwDw=' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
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
