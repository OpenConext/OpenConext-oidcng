# Changelog

## 9.0.0

- Add proxied token introspection ([AARC-G052](https://doi.org/10.5281/zenodo.10205863)): the `/introspect` endpoint can forward requests for access tokens issued by other, trusted Authorization Servers. Disabled by default, see `features.proxied-token-introspection` and the [README](README.md#proxied-token-introspection)
- The `/introspect` endpoint returns `{"active": false}` instead of a 400 for tokens that are signed with an unknown key
- Update java dependencies (Spring Boot 4.2.0, OpenSAML 5.2.3, Nimbus oauth2-oidc-sdk 11.39.1, Bouncy Castle 1.87, Tink 1.24.0). Building now requires Maven 3.9.0 or higher
- Migrate from Mongock 4.3.8 to 5.5.1. Changes that were already applied are not executed again
- Store the sessions in MongoDB with Jackson 3. Existing sessions remain valid
- Start a new login for a new authorization request in a session that is still authenticated for a previous request, for example after an approved device code or an abandoned consent. Since 8.7.2 these requests were rejected with a 401, which mostly affected clients using PKCE as every request has another `code_challenge`

## 8.7.3

- Fix authorization requests sent with POST, which 8.7.2 rejected after authentication. For POST requests the saved redirect URL contains no parameters, so the original request parameters are now stored with the authentication request and the replay check compares against those

## 8.7.2

- Security hardening of the authorization flow: the authenticated session is now bound to the client and request it was started for (authorization, consent and device flow)
- Require the `code_verifier` in the token endpoint whenever a `code_challenge` was provided, and no longer log it
- Apply the allowed resource servers check to `client_credentials` tokens in the `/introspect` endpoint. Make sure the allowed resource servers are configured for these clients in Manage
- Device flow: authenticate confidential clients at the token endpoint and enforce a server-side rate limit on user code verification
- Restrict the URLs (https only, timeouts, size limit) that are fetched for request objects and client assertions
- Apply `max_age` from signed request objects
- Encode the `state` in error redirects

## 8.7.1

- Add an explicit role check to the `manage/connections` endpoint

## 8.7.0

- Migrate to Spring Boot 4.1 (4.1.1) and add a test for Mongo session serialization ([#358](https://github.com/OpenConext/OpenConext-oidcng/issues/358))
- Update java dependencies (Spring Security, OpenSAML 5.2.1, Nimbus oauth2-oidc-sdk 11.34, Spring Session MongoDB)
- Docker image: use the OpenConext base containers with a JRE Alpine image instead of a JDK
- Update GitHub Actions dependencies; Dependabot now only proposes security updates and other running GitHub Actions are cancelled
- Include the client ID in `InvalidGrantException` messages and suppress their stack traces ([#329](https://github.com/OpenConext/OpenConext-oidcng/issues/329))
- Catch OAuth2 parse exceptions in the `/userinfo` endpoint and return a 401 `invalid_request` with a `WWW-Authenticate` header when the access token is missing ([#338](https://github.com/OpenConext/OpenConext-oidcng/issues/338), [#339](https://github.com/OpenConext/OpenConext-oidcng/issues/339))
- Return a 404 in the error controller for `NoResourceFoundException`
- Fix the error message for missing scopes in the authorization endpoint to show the granted scopes
- Add tests for `private_key_jwt` client authentication with a signing certificate URL, including the no-matching-key case ([#371](https://github.com/OpenConext/OpenConext-oidcng/issues/371))
- Device authorization: only approve a device code when the state matches and the authorization is still pending, to avoid replays

## 8.6.0

- Update java dependencies
- Add URI too long validation to authorization endpoint
- Validate parameters MultiValueMap instead of query string to support both GET and POST requests
- Optimize parameter size calculation to avoid intermediate string allocation
- Calculate URL-encoded size incrementally to avoid heap issues with large parameters
- Do not throw 400 for missing signing keys #328
- Do not skip attribute manipulation if IdP and RS are the same institution

## 8.5.0

- Logging improvements

## 8.4.1

- Only replace the `eduId` in the `/introspect` during attribute pseudonymisation when the result from
  `/attribute-manipulation` contains an eduID ([#319](https://github.com/OpenConext/OpenConext-oidcng/issues/319))

## 8.4.0

- Only call the `/attribute-manipulation` in the `/introspect` endpoint when the Resource Server has an
  institutionGUID ([#1050](https://github.com/OpenConext/OpenConext-myconext/issues/1050))
- Upgrade to Spring Boot 3.5.8
- Avoid `NullPointerException` in comparing redirect URI's with defensive comparisons
- Support for native applications with IPV6 [::1] as the hostname
- Upped dependencies for logstash, zxing, commons-io, jakarta.xml, actions/cache and codecov-action

## 8.3.0

- Only call the `/attribute-manipulation` in the `/introspect` endpoint when entityID's and institutionGUID's are
  different ([#1041](https://github.com/OpenConext/OpenConext-myconext/issues/1041))

## 8.2.0

- Added the authenticating authority to the user_info endpoint
- Upped dependencies for nimbusds, bouncycastle and opensaml

## 8.1.1

- Bugfix for Spring Crypto not accepting BCrypt secrets longer than 72 bytes

## 8.1.0

- Allow POST requests to `/oidc/authorize` (enables form_post
  submissions) ([#263](https://github.com/OpenConext/OpenConext-oidcng/issues/263))
- Ensure URIs passed in the `login_hint` are absolute (
  PR [#271](https://github.com/OpenConext/OpenConext-oidcng/pull/271))
- Prevent duplicate keys ([#239](https://github.com/OpenConext/OpenConext-oidcng/issues/239))
- Do not expose mappings
- Add eduPersonAssurance claim
- Support preferred language user attribute
- Switch to JDK 21 and upgrade Spring Boot and dependencies (oauth2-oidc-sdk 11.23.1, OpenSAML 5.1.4, xmlsec 4.0.4,
  BouncyCastle 1.80, logstash-logback-encoder 8.1)
- Enable @Scheduled annotations in standalone mode
- Include SRAM services
- Build improvements: ARM images, Docker deployment refactoring, multi-module Maven structure
- CI and plugin upgrades

## 8.0.1

- Backward compatibility for comma-separated scope
  values ([#238](https://github.com/OpenConext/OpenConext-oidcng/issues/238))
- Device code flow textual fixes (NL)

## 8.0.0

- Migrate to Spring Boot 3 (incl. Spring Security 6) and align codebase accordingly
- Migrate SAML stack to OpenSAML 5; adapt request/response handling and validations
- Update OAuth 2.0 / OIDC SDK to 11.22.1 (PR [#229](https://github.com/OpenConext/OpenConext-oidcng/pull/229))
- Update GitHub Actions: setup-java to v4 (PR [#210](https://github.com/OpenConext/OpenConext-oidcng/pull/210)),
  codecov-action to 5.3.1 (PR [#227](https://github.com/OpenConext/OpenConext-oidcng/pull/227)), mongodb action to
  1.12.0 (PR [#222](https://github.com/OpenConext/OpenConext-oidcng/pull/222))
- Ensure the original SAML AuthnRequest ID is preserved in the authentication flow
- Upgrade mail SMTP dependency and related test adjustments
- update PKCE-related test vectors to compliant values
