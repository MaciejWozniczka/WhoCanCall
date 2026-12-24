# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

Changes that alter the text of the matrix are marked with **Matrix format**. After such an update you have to approve your files again.

## [0.3.0] - 2026-12-24

### Added

- `AssertMatchesRequestsAsync` checks the matrix with real requests to the endpoints you choose.
- `EvaluateRequirement<T>()` and `EvaluateAssertions()` run your own authorization rules that depend only on the user, and give a result instead of `?`. When a rule reads the request or throws, the result is still `?`.
- `WithScheme` in a profile, for policies with an authentication scheme other than the default one.
- `WithScopes` in a profile, for scopes in one claim separated by spaces.
- `ToMarkdown` renders a report for a pull request, optionally with the changes since an earlier matrix.

### Fixed

- On .NET 11, endpoints with `.ShortCircuit()` showed `401` or `403` although nothing protects them. The conformance tests now run on .NET 8, 9, 10 and 11.
- The description of changes left out a profile named `Decision` or `Unknown`. The test failed as it should, but did not say why.
- A line break in a policy name or a display name could add a line to the matrix that looked like another endpoint.

### Changed

- **Matrix format:** `AuthorizeFilter`, also a global one, is evaluated like any other policy. Endpoints with this filter showed `?` before.

## [0.1.0] - 2026-12-24

The first version.

### Added

- Access matrix for controllers and minimal APIs on .NET 8 and later.
- Profiles: anonymous, signed in, one or more roles, claims and a user name.
- Support for `[Authorize]`, roles, policies, `[AllowAnonymous]`, `DefaultPolicy`, `FallbackPolicy` and `IAuthorizationRequirementData`.
- The result `?` with a reason when access cannot be determined.
- `VerifyAsync` compares the matrix with an approved file and describes the changes.
- `AssertEveryEndpointIsDecidedAsync` finds endpoints without an access decision.
- `Exclude` and `Label` for endpoints that need special treatment.

[0.3.0]: https://github.com/MaciejWozniczka/WhoCanCall/releases/tag/v0.3.0
[0.1.0]: https://github.com/MaciejWozniczka/WhoCanCall/releases/tag/v0.1.0
