<div align="center">
  <a href="https://marketplace.casdoor.com">
    <img src="https://cdn.casbin.org/img/casdoor-logo_1185x256.png" alt="Casdoor" width="400">
  </a>

  <h3>Casdoor Integrations</h3>

  <p>
    The official content of the <a href="https://marketplace.casdoor.com">Casdoor Marketplace</a>: app integrations, identity provider templates,<br>
    sign-in themes and actions that Casdoor admins can install from the Marketplace page of the Casdoor admin console.
  </p>

  <p>
    <a href="https://marketplace.casdoor.com"><strong>Marketplace</strong></a> &middot;
    <a href="https://github.com/casdoor/casdoor-marketplace"><strong>Marketplace website</strong></a> &middot;
    <a href="https://github.com/casdoor/casdoor"><strong>Casdoor</strong></a> &middot;
    <a href="https://casdoor.ai/docs/overview"><strong>Casdoor docs</strong></a> &middot;
    <a href="https://discord.gg/5rPsrAzK7S"><strong>Discord</strong></a>
  </p>

  <p>
    <a href="https://github.com/casdoor/casdoor-integrations/actions/workflows/build.yml">
      <img src="https://img.shields.io/github/actions/workflow/status/casdoor/casdoor-integrations/build.yml?branch=master&style=flat-square&label=build" alt="Build Status">
    </a>
    <a href="https://marketplace.casdoor.com">
      <img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcasdoor%2Fcasdoor-integrations%2Fdist%2Findex.json&query=%24.integrations.length&label=integrations&style=flat-square&color=blue" alt="Integrations">
    </a>
    <a href="https://github.com/casdoor/casdoor-integrations/commits/master">
      <img src="https://img.shields.io/github/last-commit/casdoor/casdoor-integrations?style=flat-square" alt="Last commit">
    </a>
    <a href="LICENSE">
      <img src="https://img.shields.io/github/license/casdoor/casdoor-integrations?style=flat-square" alt="License">
    </a>
    <a href="https://discord.gg/5rPsrAzK7S">
      <img src="https://img.shields.io/discord/1022748306096537660?style=flat-square&logo=discord&label=Discord&color=5865F2" alt="Discord">
    </a>
  </p>
</div>

## Contributing

- **Add an integration**: copy a similar one under `integrations/<type>/`, follow the sections below, run `npm run check`, and open a pull request. CI validates every manifest against the schemas in `schema/`.
- **Request an integration**: [open an issue](https://github.com/casdoor/casdoor-integrations/issues/new) with the app or identity provider you need.
- Once merged, an integration shows up on the [Marketplace](https://marketplace.casdoor.com) at its next build, and on Casdoor's Marketplace page once jsDelivr refreshes its cache of the `dist` branch (up to 12 hours).

## Layout

```
integrations/<type>/<id>/
  integration.json   manifest, see schema/integration.schema.json
  ...                content files for the type
schema/              JSON Schemas for the manifest and content files
scripts/build.mjs    validates everything and writes dist/
```

`<type>` is one of `app`, `provider`, `theme`, `action`. `<id>` is unique across all types and becomes the page address `/integrations/<id>`.

## App integrations

Single sign-on for an app people run, such as Grafana or GitLab.

| File | Contents |
|---|---|
| `integration.json` | Name, description, logo, categories, and the variables the installer asks for (usually `appUrl`) |
| `application.json` | The Casdoor application to create: redirect URLs, token group format ([schema](schema/app/application.schema.json)) |
| `guide.json` | Setup guide for the app's side: steps with code or form fields, tips, FAQs, and the app documentation the settings come from ([schema](schema/guide.schema.json)) |
| `logo.svg` | Optional |

The first step of every guide, registering the app in Casdoor, is generated from `application.json`, so `guide.json` starts with the app's own settings.

## Provider templates

An identity provider people already have accounts with, set up as a sign-in provider in Casdoor, such as Keycloak or authentik.

| File | Contents |
|---|---|
| `integration.json` | Name, description, logo, and the variables for the other side's address (e.g. `keycloakUrl`, `realm`) |
| `provider.json` | The Casdoor provider to create: type `OIDC` (or `Custom` for plain OAuth 2.0), issuer, endpoints, scopes, PKCE, user mapping ([schema](schema/provider/provider.schema.json)) |
| `guide.json` | The steps on the other side: registering Casdoor as a client, with redirect URI `{{casdoorUrl}}/callback` |
| `logo.svg` | Optional |

The last two steps of every guide, adding the provider in Casdoor and putting it on an application, are generated from `provider.json`.

- Casdoor's sign-in page builds the authorization request from `customAuthUrl` even for OIDC, so list the endpoints rather than relying on discovery. Always set `customUserInfoUrl`: several providers (Authelia, authentik, ZITADEL) keep profile claims out of the ID token.
- Casdoor sends the client secret with HTTP Basic first (Go's oauth2 auto-detection), so the other side can keep `client_secret_basic`.
- For a `Custom` provider whose requests don't follow OAuth 2.0, such as `appid` and `secret` instead of `client_id` and `client_secret`, or a userinfo endpoint that takes the token's fields in its query, write the URLs with `{name}` placeholders (single braces, filled in at sign-in, unlike `{{variables}}`). `customAuthUrl` gets `clientId`, `redirectUri`, `scope`, `state` and `codeChallenge`; `customTokenUrl` gets `clientId`, `clientSecret`, `code`, `redirectUri`, `codeVerifier` and `state`, and its query is posted as the form body; `customUserInfoUrl` gets `clientId`, `state` and any field of the token response, and is requested without an `Authorization` header. See [chaoxing](integrations/provider/chaoxing/provider.json).
- Casdoor links users of every OIDC-type provider in an organization through one user field (`oidc`), so an organization should have only one; a second one should be `Custom Flexible`, which links accounts per provider. The generated Casdoor step says so.

## The Chinese Marketplace

`"region": "cn"` in `integration.json` lists an integration only in Chinese: on the Chinese pages of the store, and in Casdoor for admins using it in Chinese. It is for platforms only used in China, such as Chaoxing; their name, description and guide are written in Chinese, under `en`. Everything else is listed in both.

## Editions

Everything in this repository is free. The paid integrations of the Marketplace, such as the templates of Chinese office systems, carry `"edition": "Commercial"` or `"Enterprise"` in `integration.json`, are kept elsewhere and are not on the CDN: the Marketplace server lists them in `paid-index.json` and gives their files only to a Casdoor that sends a license of that edition or a higher one, with the license written into the files. They build against `sdk/` here.

## Themes

A look for the sign-in pages of a Casdoor application.

| File | Contents |
|---|---|
| `integration.json` | Name, description, at least one screenshot, and variables such as an accent color |
| `theme.json` | Application fields in the shape of Casdoor's **Export JSON**: `themeData`, `formOffset`, `formCss`, `formCssMobile`, `formSideHtml`, `footerHtml`, `formBackgroundUrl`, `formBackgroundUrlMobile` ([schema](schema/theme/theme.schema.json)) |
| `screenshot.png` | 1280×800 screenshot of the sign-in page, taken from a real Casdoor with the variables at their examples |

- CSS hooks: `.login-background`, `.login-topbar` (Casdoor 4.20.0 and later; `.login-background > div:first-of-type` before that), `.login-content`, `.login-panel`, `.login-form`, `.login-logo-box`, `.side-image`, `#footer`. Without `formCssMobile`, phones get no custom CSS at all.
- Form CSS may load fonts and images, with `url()`, `@font-face` and `@import`, from places an organization admin cannot read the access logs of: relative URLs on the Casdoor itself, `data:` URIs, Google Fonts, Fontsource on jsDelivr, `cdn.jsdelivr.net/gh/casdoor/` and Casdoor's own CDNs. `@import` is limited to Google Fonts and Fontsource stylesheets. Anything else, image functions other than `url()`, backslashes and HTML make Casdoor keep the old CSS when an organization admin saves it, and the build rejects them. A theme that loads files needs `casdoorVersion` `>=4.20.0`: earlier versions reject every `url()`.
- A picture behind the whole page goes in `formBackgroundUrl` and `formBackgroundUrlMobile`, usually as a variable of type `url`; any address works there. Keep a default picture next to `theme.json` and point the variable's example at it on jsDelivr (`https://cdn.jsdelivr.net/gh/casdoor/casdoor-integrations@master/integrations/theme/<id>/<file>`).
- `formSideHtml` and `footerHtml` are for layout and branding. From Casdoor 4.20.0 an organization admin can save them as long as they hold only text, links, pictures, inline SVG and styles: no scripts, event handlers, forms, fields, buttons, frames or comments, and pictures and styles follow the same rule as form CSS about where files come from. Before 4.20.0 only a global admin can save them, so a theme that sets them is still marked `requiresGlobalAdmin` in the index, which those versions go by.
- The public page builds the JSON for Casdoor's **Import JSON** button, so a theme can also be applied by hand, without the Marketplace installer.

## Variables

Content files write values that differ per installation as `{{name}}`:

| Variable | Public page shows | Filled in by |
|---|---|---|
| `casdoorUrl` | `https://auth.example.com` | Casdoor |
| `clientId` | `<client ID>` | App integrations: Casdoor, from the new application. Provider templates: the admin, from the other side |
| `clientSecret` | `<client secret>` | Same as `clientId` |
| anything in `variables` | its `example` | the admin, in the install form |

Variable types are `string`, `url` (no trailing slash) and `color` (`#rrggbb`). The installer must HTML-escape values it puts into HTML fields, and check colors.

The installer should also set a provider's `customLogo` to the integration's logo, since templates leave it empty and Casdoor otherwise shows a generic icon on the sign-in button.

## Writing a guide

- Take every setting of the other side from its own documentation and list it in `sources`. Check Casdoor's side against the Casdoor source code.
- For app integrations: Casdoor's default JWT ID token has the username in `name`, the display name in `displayName`, and `email`, `email_verified` and `groups`; it has no `preferred_username`. `/api/userinfo` returns the standard `preferred_username`, `name`, `email` and `groups`. JWT-Standard tokens carry no groups.
- Text may use `` `code` `` and `**bold**`.
- Bump `version` in `integration.json` whenever any file of the integration changes.

## Actions

Code that Casdoor runs, such as a payment or SMS provider: a Go `main` package compiled to WebAssembly, which Casdoor runs in a sandbox. The only way out is `sdk.Fetch`, to `https` URLs on the hosts in the manifest's `permissions.hosts`; the module sees nothing of Casdoor but what each call passes in.

| File | Contents |
|---|---|
| `integration.json` | Name, description, logo and `permissions.hosts` (required) |
| `action.json` | `kind` (`payment`, `sms`, `push`, `syncer`, `idp`, `idv`, `password-check`, `password-migration`, `cert` or `import`), `abi` (`1`) and the file name of the compiled `module` ([schema](schema/action/action.schema.json)) |
| `go.mod`, `*.go` | The Go `main` package, built with the SDK in [`sdk/`](sdk) |
| `guide.json` | Optional: setup steps for the public page |

- A payment action calls `sdk.RegisterPayment` from `init` with a type that has `Pay` and `Notify`. Installing it adds a payment provider of type **Plugin**; the provider's client ID, client secret, host and so on reach the action as `sdk.Config`. See [`integrations/action/revolut`](integrations/action/revolut).
- An SMS action calls `sdk.RegisterSms` from `init` with a type that has `SendSms`. Installing it adds an SMS provider of type **Plugin**; the provider's sign name (the sender) and template code reach the action in `sdk.Config` too. See [`integrations/action/vonage`](integrations/action/vonage).
- A push action calls `sdk.RegisterPush` with a type that has `SendPush`. Installing it adds a notification provider of type **Plugin** that sends the sign-in confirmations of the push MFA to the user field named by `receiverField` in `action.json`.
- An import action calls `sdk.RegisterImport` with a type that has `List`, which returns the objects of the other system in Casdoor's own JSON, a page at a time, for the kinds `certs`, `groups`, `applications`, `users`, `roles` and `permissions`; the migration's host, client ID, client secret and metadata reach it in the config and the uploaded files in the request. With `Test` (`sdk.ImportTester`) it checks the connection, and with `VerifyImportedPassword` (`sdk.ImportedPasswordVerifier`) it checks the passwords of the users it returned with the password type `plugin`.
- A syncer action calls `sdk.RegisterSyncer` with a type that has `ListUsers` and `TestConnection`; the syncer's host, user and password reach it as `Host`, `ClientId` and `ClientSecret`. If the type also has `ListGroups` (`sdk.GroupSyncer`), the action imports the department tree too (`syncer.listGroups`), and each user's `Groups` lists the IDs of its departments.
- An idp action calls `sdk.RegisterIdp` with a type that has `GetToken` and `GetUserInfo`. Installing it adds an identity provider of type **Plugin** for a third-party sign-in with an authorization code: the admin writes the platform's authorization page into the provider's Auth URL, with the placeholders `{clientId}`, `{redirectUri}`, `{state}` and `{scope}`, and the action turns the code into the user. Its guide should give that template. An idp action that signs in on the sign-in page itself, such as with a crypto wallet, implements `sdk.ChallengeIdentityProvider` instead and names a JavaScript module in the `script` of `action.json`: the sign-in page loads it when the user clicks the provider, it asks Casdoor for a challenge (`GetChallenge`), has the user answer it and finishes with the answer as the code, which `GetTokenWithChallenge` checks against the challenge Casdoor kept in the session; the admin leaves the Auth URL empty.
- An idv action calls `sdk.RegisterIdv` with a type that has `Verify`. Installing it adds an ID verification provider of type **Plugin** that checks a user's ID card and real name (and phone, for checks that include it). A mismatch is a result with `Ok` false and a `Reason` for the user, not an error. A check that sends the user to the service's own page, such as a document and selfie check, answers the first call with `RedirectUrl` and `SessionId`; Casdoor sends the user there with `ReturnUrl` as the way back and calls again with the `SessionId`, and the action answers with the result, or `Pending` while the service is still deciding. See [`integrations/action/stripe-identity`](integrations/action/stripe-identity).
- A cert action calls `sdk.RegisterCert` with a type that has `Verify`. An organization picks it as the certificate verifier of its certificate login, and Casdoor then hands it the certificates the user presented, the trusted CAs, the CRLs it fetched and, for a UKey plug-in, the challenge and its signature. A certificate that doesn't pass is a result with `Valid` false and a `Reason` (`expired`, `untrusted`, `revoked`, `signature` or `invalid`), not an error; a valid one returns the certificate's `Fields` (`CN`, `SERIALNUMBER`, `Email`, `UID`, `Fingerprint`).
- A password check calls `sdk.RegisterPasswordCheck`, a password migration `sdk.RegisterPasswordVerify`; the organization's security settings run them.
- `Notify` should ask the payment service for the state of the order rather than trust the request body.
- Libraries built on `net/http`, such as a payment service's official Go SDK, work through [`sdk/nethttp`](sdk/nethttp), at the cost of a larger module.
- The build compiles the action with [TinyGo](https://tinygo.org): `tinygo build -target=wasip1 -buildmode=c-shared -no-debug -opt=z -scheduler=none`, or without `-scheduler=none` when the package starts goroutines (`crypto/x509` and `net/http` do). A module is about 0.5 MB, so Casdoor can store it under MySQL's default 4 MB packet; the Go toolchain made 4.5 MB. The build writes the module next to `bundle.json` and adds its `sha256` to `action.json`, which Casdoor checks on install. With the same TinyGo, Go and Binaryen versions (see `.github/workflows/build.yml`) the module comes out byte for byte the same, so a reviewer can rebuild it.

## Build

```bash
npm ci          # actions also need Go, TinyGo and Binaryen's wasm-opt on the PATH
npm run check   # validate only
npm run build   # validate and write dist/
```

`dist/index.json` lists every integration; each version is in `dist/integrations/<id>/<version>/bundle.json` (manifest plus content files) with its logo, screenshots and, for an action, its module. Paths in `index.json` are relative to it.

On every push to master, CI publishes `dist/` to the `dist` branch. Casdoor instances read it from `https://cdn.jsdelivr.net/gh/casdoor/casdoor-integrations@dist` by default (`marketplaceUrl` in Casdoor's `conf/app.conf` points them to a mirror), and [casdoor-marketplace](https://github.com/casdoor/casdoor-marketplace) builds the public pages from it.

Logos are from [Simple Icons](https://simpleicons.org) (CC0) or the owners' own websites; the names and marks belong to their owners.
