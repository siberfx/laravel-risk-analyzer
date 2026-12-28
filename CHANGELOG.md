# Changelog

All notable changes to this package are documented here.

## [2.12.0] - 2026-12-28

Livewire apps can get new findings with this release, mostly `orderBy($this->sortField)` with a column the visitor can choose.

### Added
- **Livewire support.** The browser can set public properties and call public actions with any arguments, so the PHP rules now treat these as input:
  - public properties of components and form objects that can hold text. `#[Locked]`, `int`/`float`/`bool`, enum and model properties are not input. `#[Url]` properties are, also when locked and in `mount()`, because Livewire fills them from the query string.
  - parameters of public actions and event listeners, and values passed to `updating`/`updated` hooks.
  - `$this->all()`, `$this->only()` and `$this->validate()`.
  - `$this->validate()` and `$this->validateOnly('name')` make a property safe as a column name, like `$request->validate()`.
- Class-based single-file components (Livewire 4 and Volt) in `.blade.php` files are scanned by the PHP rules.
- README: a Livewire section with what counts as input and how to fix findings.

### Changed
- Input is followed through `$this->property` within a method in every class: `$this->q = $request->input('q')` followed by raw SQL with `$this->q` is critical instead of medium. Checks such as `in_array($this->sort, [...])` count too.

## [2.11.0] - 2026-12-28

This release fixes cases where the scanner reported nothing for vulnerable code. Expect new findings in existing projects; review them, then fix or baseline them.

### Fixed
- **Input is followed through branches.** A default set in one branch (`if ($x === null) { $x = '1'; }`, an `else`, a `switch` case, a loop or a `catch`) no longer hides the input that reaches a sink on another path.
- **Sanitizers only count for what they protect.** `strip_tags()`, `htmlspecialchars()` and `e()` no longer make a value safe for SQL, shell commands, paths or redirects; `basename()` is safe for paths and URLs, not for SQL, commands or output; `escapeshellarg()` only for commands; `filter_var()` depends on its filter (`FILTER_VALIDATE_URL` does not stop SSRF, no filter does nothing).
- `mass-assignment` follows `$data = $request->all(); User::create($data);`.
- **A first-class callable such as `Str::lower(...)` crashed the code rules**, and the crash dropped the code findings of every file. The crash is fixed, and a failure in one file no longer affects the others.
- `vulnerable-dependency` reports an advisory as medium when OSV lists it but its details cannot be loaded. It used to be dropped silently.
- A new copy of a baselined line in the same file is reported. Baselines now store a `count` per finding. Files written by older versions keep accepting every copy until you run `risk-analyzer:baseline` again.
- `hardcoded-secret` and `frontend-secret` find provider tokens inside longer strings, such as `Bearer ghp_...` or a clone URL.
- SARIF reports contain the installed package version instead of `1.0.0`.
- The README states the right number of rules (50).

### Changed
- `parse-error` and `scanner-error` are high instead of info, so a scan that could not check a file or run a rule fails by default. Use `rules.severity` to change that, e.g. `'parse-error' => 'info'`.
- Fewer false positives after a check: values compared with literals, `in_array()` allow-lists, `is_numeric()`, `ctype_*()` and anchored `preg_match()` patterns are safe where the check holds, in raw SQL too.

### Added
- `runtime.service_timeout` (default 5 seconds): how long `unsupported-runtime` waits for the database and Redis servers.
- `Siberfx\RiskAnalyzer\Code\Sink` for custom rules: `$file->taint->isTainted($value, Sink::Html)`, or override `sink()` in an `AbstractCodeRule`. Calls without a sink behave as before.

## [2.10.1] - 2026-11-22

### Fixed
- CI on PHP 8.6: the dev dependencies allow Pest 5 (`pestphp/pest` `^4.0|^5.0`), because Pest 4 needs a paratest that caps PHP at 8.5. The unused `pestphp/pest-plugin-laravel` is removed.
- PHP 8.6 is tested with Laravel 13 only. Laravel 12 allows PHP 8.6, but its Testbench 10 conflicts with the PHPUnit 13.4 that PHP 8.6 needs, so that pair is left out of the CI matrix (noted in the README). Installing the package is not affected.

## [2.10.0] - 2026-11-22

### Added
- PHP 8.6 support: composer.json allows `~8.6.0`, CI tests on 8.6, and `unsupported-runtime` knows the 8.6 security-support date (2030-12-31) offline.

## [2.9.0] - 2026-11-18

### Added
- `vulnerable-dependency` also checks the packages actually installed, not only the lockfiles: `vendor/composer/installed.json` (Composer 2 and 1 formats, following `config.vendor-dir` from composer.json) and npm's `node_modules/.package-lock.json`, in the project root and in frontend folders. This catches a `vendor/` or `node_modules/` folder that differs from the lockfile, and servers deployed without one.
  - A version that is both locked and installed is reported once, against the lockfile.
  - A version found only in the installed packages is reported against `vendor/composer/installed.json` or `node_modules/.package-lock.json`. When the lockfile pins another version, the remediation says so and suggests `composer install` or `npm ci`. Findings have an `installed` flag in `meta`.
- `dependencies.installed` config option (default `true`) to turn this off.

## [2.8.1] - 2026-11-16

### Added
- `risk-analyzer:ignores` (also `vendor/bin/risk-analyzer ignores`) lists every active ignore with its reason: `routes.ignore` and the other config ignores, `#[RiskAnalyzerIgnore]` on routes, and inline `risk-analyzer-ignore` comments in PHP, Blade, frontend and infrastructure files. Secret values from `secrets.allow` are masked.
- `--json` prints the list as a snapshot. `--check=<file>` fails only for ignores that are not in the snapshot, so new ignores get reviewed in CI. Removed ignores do not fail the check, and moving code does not either, because ignores are compared by what they cover, not by line number.
- A commented `routes.ignore` example with reasons in the published config.
- README: "What the scanner does not read" (Node server code, client-side routers and guards, GraphQL and OpenAPI, authorization inside controllers), the middleware names accepted as protection, and a CI snippet that fails on new ignores.

### Changed
- `unprotected-route` remediation text says that a React, Vue or Angular router guard does not protect an endpoint, and points at `routes.ignore` for intentionally public routes and SPA shells.

### Notes
- The class-name check for guards is case-sensitive: a lowercase alias such as `role:admin` does not count as protection. This is documented, not changed.

## [2.8.0] - 2026-11-16

### Added
- `apt-hardening` (infrastructure): Dockerfiles, shell scripts and GitHub Actions workflows that add APT sources marked `trusted=yes` (high), turn off repository or certificate checks with `Acquire::AllowInsecureRepositories` or `Acquire::…::Verify-Peer` (high), or use plain `http://` package mirrors (medium). Included in `--infrastructure`.
- `apt-configuration` (filesystem): on a Debian or Ubuntu host, reads `/etc/apt` and reports plain `http://` sources together with a non-zero `Acquire::Retries` (medium), the setup described for CVE-2026-109518, where an attacker on the network path to a mirror can manipulate APT's HTTP traffic. Debian 12 and Ubuntu 22.04 retry failed downloads by default, so the check uses that default unless `Acquire::Retries` is set. Sources marked `trusted=yes` and turned-off checks are high. The rule is skipped on other systems and runs in standalone scans too.

### Notes
- The CVE details come from a third-party summary. Its CVSS score was pending, and it was not in the Debian or Ubuntu trackers when checked, so the rule is a hardening check, not a confirmed match. Default Debian 12 and Ubuntu 24.04 source files often use `http://` mirrors, so expect the medium finding on such hosts until the sources are switched to `https://`.

## [2.7.2] - 2026-10-25

### Added
- Standalone mode for projects that are not Laravel apps (Symfony, Yii2, plain PHP, or a frontend or deploy repository):
  - `vendor/bin/risk-analyzer` has `scan`, `baseline` and `rules` with the artisan options, plus `--project` (default: the current directory) and `--config`.
  - Install it per project or globally with `composer global require`. The scanned project can target any PHP version.
  - All rules run except the configuration & route rules, which need a booted Laravel app.
  - Without a config file the whole project is scanned, minus `vendor`, `var`, `runtime`, `web/assets`, `node_modules`, tests and caches. A `risk-analyzer.php` or `config/risk-analyzer.php` in the project (same format as the Laravel config) changes that.
- `Siberfx\RiskAnalyzer\Standalone::scan($path, ...)` returns a `Report`, for PHPUnit and Pest suites outside Laravel: `Standalone::scan(__DIR__.'/..')->assertClean('high')`.
- `xss-echo`: `echo`, `print` and `<?= ?>` of request input without escaping (plain PHP pages, Yii2 views).
- `xss-twig`: Twig `{{ …|raw }}` and `{% autoescape false %}`, in Symfony templates and in Laravel apps using TwigBridge. Request data (`app.request.query`, `request('q')`, `request().input()`, `old()`) printed raw is high; other raw output is low.
- `sql-injection` covers PDO (`query`, `exec`, `prepare`), mysqli, `pg_query`, `sqlsrv_query` and `oci_parse`; Doctrine DBAL (`executeQuery`, `fetchAllAssociative`...), DQL (`createQuery`, `createNativeQuery`) and QueryBuilder conditions built from input; and Yii2 `createCommand`, `findBySql` and string `where()`/`andWhere()`. SQL with separately bound parameters is only reported when input reaches it.
- `open-redirect` covers Symfony `new RedirectResponse()` and `$this->redirect()`, and Yii2 `$this->redirect()` and `Yii::$app->response->redirect()`.
- Input from Yii2 (`Yii::$app->getRequest()`, `getBodyParam()`, `getQueryParam()`, `getRawBody()`) and Symfony (`$request->toArray()`, `RequestStack::getCurrentRequest()`) is tracked.
- `unsupported-runtime` checks the Symfony version in `composer.lock` (when `symfony/framework-bundle` is installed) and, outside Laravel, the Laravel version from `composer.lock`.
- Framework guides: [Symfony](docs/symfony.md), [Yii2](docs/yii2.md) and [plain PHP](docs/plain-php.md), linked from the README.

### Changed
- `secrets-in-git` skips templates (`*.example`, `*.dist`, `*.sample`, `*.template`), committed `vendor/` and `node_modules/` code, and `.pem`/`.key` files without a private key. In Symfony projects, committed `.env` and `.env.<env>` files are only reported when they contain a real-looking secret: low for `.env.dev`/`.env.test`, medium otherwise. `.env.local` stays critical.
- Frontend rules skip vendored libraries and build output: files with a `/*!` or `@license` banner, `*.bundle.js`/`*.chunk.js`, and minified files.
- Values containing "changeme" (such as Symfony's `!ChangeMe!`) are treated as placeholders, not secrets.
- `RiskAnalyzer` accepts any Illuminate container, not only a Laravel application, and has `isLaravel()`, `basePath()` and `config()`.
- `illuminate/config` and `illuminate/container` are listed as requirements; they were already installed with the other Illuminate packages.

## [2.7.1] - 2026-10-25

### Changed
- `--frontend` now limits the scan to the frontend: the frontend rules plus `vulnerable-dependency` for the frontend's JavaScript lockfiles (those inside the frontend folders, or the root lockfile for folders inside the project without one, such as `resources/js`). PHP, configuration, Composer and filesystem rules no longer run with it. It also works without folders: `--frontend` alone scans `frontend.paths`.
- `--only` and `--skip` narrow a scoped scan; an `--only` that matches nothing in the scope is an error.
- `scan(frontend: [...])` from code follows the same rules: `null` is a full scan, `[]` the frontend in its configured folders.

### Added
- `--infrastructure` for `risk-analyzer:scan` and `risk-analyzer:baseline`: only the Docker, compose, script and GitHub Actions rules, plus `unsupported-runtime` for versions pinned in those files. `--infrastructure=deploy` (repeatable) searches those folders instead of `infrastructure.paths`; a missing folder is an error. With `--frontend` both scopes run.
- The console header lists the infrastructure folders searched, and JSON reports have an `infrastructure` key.

## [2.7.0] - 2026-10-25

### Added
- An `infrastructure` rule category for Dockerfiles, compose files, shell scripts, Makefiles, `Envoy.blade.php` and GitHub Actions workflows, found under `infrastructure.paths` (default: the project root; `vendor`, `node_modules`, `storage`, `public`, `.git` and worktrees are skipped). `#` comments are ignored, and `# risk-analyzer-ignore <rule>` suppresses a line.
  - `dockerfile-hardening`: secrets in `ENV` (high) or build `ARG`s (medium); `ENV` copying a build value into the image; `COPY .` with no `.dockerignore` (medium) or one that does not exclude an existing `.env` (high); `ADD` of remote URLs without `--checksum`; base images without a tag or on `:latest`; a final stage running as root (low); the shell checks on `RUN` lines.
  - `compose-hardening`: `privileged: true` and a mounted Docker socket (high); `network_mode: host`, dangerous `cap_add`, unconfined seccomp/AppArmor (medium); literal secrets in `environment:` (high); `MYSQL_ALLOW_EMPTY_PASSWORD`; database, cache, search and queue ports published on every interface (medium in production compose files such as `docker-compose.prod.yml`, low otherwise).
  - `shell-script-risks`: provider tokens (critical), literal secrets in variables, `mysql -p<password>` and credentials in URLs (high); `curl … | sh`, `chmod 777`, TLS checks turned off, `eval` of a variable (medium); `rm -r "$DIR/"` without `${DIR:?}` (low).
  - `ci-workflow-risks`: issue and pull request fields (title, body, branch name, commit message...) expanded inside `run:` or `actions/github-script` (high); `pull_request_target` workflows that check out the pull request head (high); `permissions: write-all` (medium); third-party actions not pinned to a commit SHA (low, one finding per workflow); the shell checks on `run:` steps.
- `unsupported-runtime` checks PHP base images in Dockerfiles and compose files (`php:8.1-fpm`, `serversideup/php:8.2-fpm-nginx`, `bitnami/php-fpm:8.1`...) against PHP's end of support.
- `infrastructure` config section: `paths` and `exclude`.

### Changed
- `--changed` limits infrastructure rules to the changed files.
- Folder walks skip excluded folders (`vendor`, `node_modules`...) instead of listing their files and filtering them out afterwards.
- `.worktrees` is excluded from the frontend rules.

## [2.6.1] - 2026-10-25

### Added
- A `frontend` rule category for React, Vue and Angular code: `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.vue` and Angular `.html` templates in `frontend.paths` (default `resources/js`, `resources/ts`). `node_modules`, build output, tests, minified bundles and type declarations are skipped.
  - `xss-frontend`: `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `bypassSecurityTrust*()`, `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`. High when URL, route or message input reaches them (directly or through a variable assigned from it in the same file), medium for other values, low when sanitised with DOMPurify. String literals and constants are skipped.
  - `frontend-secret`: provider tokens and literal secrets in frontend code, which ship to every visitor (Google browser keys are low), and `VITE_`/`MIX_`/`NG_APP_`/`REACT_APP_`/`VUE_APP_`/`NEXT_PUBLIC_` variables named like secrets in `.env` files or read in code, which bundlers copy into the build.
  - `frontend-code-execution`: `eval()`, `new Function()`, `setTimeout`/`setInterval` with a string.
  - `frontend-open-redirect`: `location.href`, `location.assign/replace`, `window.open` and `href`/`src` bindings set to URL or route input; `javascript:` URLs in templates (placeholders like `javascript:void(0)` are low).
  - `frontend-postmessage`: `postMessage(…, '*')` and window `message` listeners that never check `event.origin`.
  - `frontend-token-storage`: auth tokens (low) and passwords or secrets (medium) written to `localStorage`/`sessionStorage`.
  - `frontend-debug`: `debugger` statements (medium) and `console.log/debug/trace/dir/table` calls (low, one finding per file).
- `--frontend` for `risk-analyzer:scan` and `risk-analyzer:baseline`: frontend folders to scan instead of `frontend.paths`, e.g. a separate SPA (`--frontend=client`, repeatable or comma-separated, relative or absolute). A missing folder is an error. The console header lists the scanned folders, and JSON reports have a `frontend` key.
- `vulnerable-dependency` checks lockfiles inside frontend folders (`client/package-lock.json`...); upgrade commands start with `cd client &&`.
- `public-exposure` reports built source maps (`*.js.map`, `*.css.map`) under `public/` as low, one finding per folder.
- `frontend` config section: `paths`, `extensions`, `exclude`. `risk-analyzer:config-sync` adds it to a published config.

### Changed
- `--changed` limits frontend rules to the changed files, like the PHP code rules.
- `secrets.allow` also applies to `frontend-secret`.

## [2.5.1] - 2026-10-25

### Added
- `--dev` for `risk-analyzer:scan` and `risk-analyzer:baseline`: forces the development profile even when `APP_ENV` is a production environment, so production-only checks (and their page requests and service connections) are skipped. The console header shows `development profile (--dev)`. Passing `--dev` with `--production` is an error.

## [2.5.0] - 2026-10-25

### Added
- `unsupported-runtime` checks, in production, the version of the default database server (MySQL, MariaDB, PostgreSQL) and of the Redis or Valkey server used by the cache, session or queue against endoflife.date (built-in dates offline): high past end of support, low within 90 days. MariaDB is recognised behind the `mysql` driver. Each check uses its own connection with a 5 second timeout, only reads the version, and skips servers it cannot reach.
- `runtime.services` config (default `true`) to turn the server checks off.

## [2.4.0] - 2026-10-25

### Added
- `php-configuration` (production): `allow_url_include` on (high), `display_errors` on (medium), `display_startup_errors` and `expose_php` on, `log_errors` off and `zend.assertions` 1 (low). Values are read from the php.ini files rather than `ini_get()`, which shows the CLI's: the PHP-FPM php.ini, `conf.d` and pool overrides next to the CLI ones on Debian/Ubuntu, or the files in the new `php.ini_files` config, plus `public/.user.ini` and `php_flag`/`php_value` in `public/.htaccess`. Each finding names the file the value came from.
- `file-permissions`: `.env`, `auth.json` and `storage/oauth-private.key` readable (medium) or writable (high) by every user on the machine, and `storage/` or `bootstrap/cache` writable by everyone (low). Skipped on Windows.
- `public-exposure` checks folders linked into `public/` (`filesystems.links`, e.g. `php artisan storage:link`) for PHP files the web server may execute, environment files, database dumps, keys, credentials, logs and `.htaccess`. Archives and other uploads are not reported there.

## [2.3.0] - 2026-10-25

### Added
- `security-headers` (production): checks one page for clickjacking protection (`X-Frame-Options` or CSP `frame-ancestors`), `Strict-Transport-Security` (missing, or `max-age` under six months), `X-Content-Type-Options: nosniff`, a `Content-Security-Policy` (missing, report-only, or allowing `'unsafe-inline'`/`'unsafe-eval'` scripts without nonces), `Referrer-Policy`, and version-revealing `X-Powered-By`/`Server` headers. The page is requested through the app's HTTP kernel (`http.probe_path`, default `/`) or from the live site (`http.probe_url`, which also sees web-server headers). A failing page is reported as info.
- `trusted-proxies`: `TrustProxies` trusting every proxy (`trustProxies(at: '*')`, `$proxies = '*'` in an app middleware, or the old `trustedproxy.proxies` config), which lets any client spoof its IP with `X-Forwarded-For`.
- `insecure-app-url` (production): `APP_URL` on `http://` (unless https is forced), or `URL::forceScheme('http')`.
- `database-tls` (production): MySQL/MariaDB connections to public hosts without an SSL CA, and PostgreSQL connections with `sslmode` disable, allow or prefer (Laravel's default). Local, socket, private-range, single-label (Docker service) and `.internal`/`.local`/`.svc` hosts are skipped.
- `http` config section: `probe_path`, `probe_url` (`RISK_ANALYZER_PROBE_URL`) and `timeout`.

## [2.2.1] - 2026-10-25

### Fixed
- Skipping a single route no longer depends on the package being installed. The `->riskAnalyzerIgnore()` route macro added in 2.1.0 only exists while the package is loaded, so with the package installed as a dev dependency, `composer install --no-dev` made every route file that used it throw `BadMethodCallException`.

### Removed
- The `->riskAnalyzerIgnore()` route macro. Replace it with the `#[RiskAnalyzerIgnore]` attribute on the route's closure, controller method or controller class, or with the `routes.ignore` config:

  ```php
  // before
  Route::get('admin/status', StatusController::class)->riskAnalyzerIgnore('unprotected-route', 'public status page');

  // after
  #[RiskAnalyzerIgnore('unprotected-route', reason: 'public status page')]
  final class StatusController { /* ... */ }
  ```

### Added
- `Siberfx\RiskAnalyzer\Attributes\RiskAnalyzerIgnore`. PHP only loads an attribute's class when it is instantiated, which only the scanner does, so routes using it keep working without the package.

## [2.2.0] - 2026-10-25

### Added
- `unsupported-runtime` checks Node.js: versions pinned in `.nvmrc`, `.node-version`, `package.json` (`engines.node`, `volta.node`), Dockerfiles, compose files and GitHub Actions `node-version`, plus the installed `node`. Each finding names the file and line it came from.
- `unsupported-runtime` checks the PHP patch level against php.net: high when a newer patch of the running branch fixed security issues, low when only bug-fix releases are newer.
- `unsupported-runtime` flags a `composer.json` `require.php` or `config.platform.php` constraint whose lowest allowed version is unsupported (medium).
- `vulnerable-dependency` reads `yarn.lock` (v1 and Berry), `pnpm-lock.yaml` (v5 to v9) and the text `bun.lock`, next to `package-lock.json`. A binary `bun.lockb` is reported as info. Upgrade commands match the package manager.
- `runtime` config section: endpoints, timeout, cache TTL, `node` and `node_binary`.

### Changed
- Support dates for PHP, Laravel and Node.js come from endoflife.date (cached for a day), with the built-in tables used offline or when it is unreachable. Existing PHP and Laravel findings keep their fingerprints.

## [2.1.0] - 2026-10-25

### Added
- `unprotected-route` recognises OAuth/SSO callbacks and webhooks (`routes.auth_flow_patterns`: callback, oauth, sso, saml, webhook). They are no longer reported as unauthenticated admin routes; callbacks without `throttle` and state-changing webhooks without signature-verification middleware are reported as low instead.
- `unprotected-route` recognises SPA catch-all routes (`admin/{any?}`, or a parameter constrained to `.*`) and judges them by the API routes under `api/{prefix}` or `{prefix}/api`: info when those all require auth, low when none can be found, high (listing them) when some are unprotected.
- `->riskAnalyzerIgnore($rules, $reason)` route macro to skip a route in `unprotected-route`, `csrf-exclusions` and `dev-tools-exposed`; with no rule ids it skips all of them.
- `routes.ignore` config: URI or route-name patterns skipped by `unprotected-route`, optionally keyed with a reason.
- `risk-analyzer:config-sync` adds options introduced by package updates to a published `config/risk-analyzer.php`, keeping your values, comments, `env()` calls and formatting. `--dry-run` lists them, `--check` fails when any are missing. Can be run from `post-update-cmd`.

### Changed
- The package config is merged recursively, so options added to nested sections (such as `routes.auth_flow_patterns`) take effect for apps that published an older config. Lists set in the published config still replace the defaults as a whole.
- Unprotected admin route findings end with the file and line of the closure or controller method that handles the route. Baseline fingerprints are unchanged.

## [2.0.1] - 2026-10-25

### Fixed
- Allow `guzzlehttp/guzzle` ^8.0 alongside ^7.9, so the package installs in Laravel 13 apps that already lock Guzzle 8. HTTP calls go through Laravel's `Http` client, which supports both; the test suite passes on Guzzle 7.15 and 8.3.

## [2.0.0] - 2026-10-23

### Changed
- `vulnerable-dependency` findings now show the advisory's CVE ids next to its OSV id, e.g. `(GHSA-wxmh-65f7-jcvw / CVE-2023-29197)`, so CVEs are visible in console and Markdown output. Baseline fingerprints are unchanged.

## [1.0.0] - 2026-10-23

### Added
- AST-based code analysis (nikic/php-parser) with intra-procedural taint tracking: request input, superglobals, uploaded file names, sanitizers, `in_array` allow-lists and validated input
- Code rules: `sql-injection`, `command-injection`, `code-execution`, `insecure-deserialization`, `path-traversal`, `ssrf`, `open-redirect`, `xxe`, `mass-assignment`, `xss-blade`, `hardcoded-secret`, `weak-cryptography`, `insecure-randomness`, `tls-verification-disabled`, `debug-leftover`
- Runtime rules on the booted app and its route table: `debug-mode`, `encryption-key`, `session-cookies`, `csrf-exclusions`, `unprotected-route`, `cors-policy`, `password-hashing`, `dev-tools-exposed`
- Dependency rules: `vulnerable-dependency` (OSV.dev, composer.lock and package-lock.json, cached), `abandoned-package`, `composer-hardening`, `unsupported-runtime`
- Filesystem rules: `public-exposure`, `secrets-in-git`
- `risk-analyzer:scan` with `--fail-on`, `--only`, `--skip`, `--production`, `--offline`, `--changed` and console/JSON/SARIF/Markdown output
- `risk-analyzer:baseline` and line-independent fingerprints
- `risk-analyzer:rules`
- Inline `risk-analyzer-ignore` comments with rule ids and reasons
- `Report::assertClean()` for use in test suites
- Custom `CodeRule` / `ProjectRule` support through config or `RiskAnalyzer::extend()`
- Support for PHP 8.4 / 8.5 and Laravel 12 / 13
