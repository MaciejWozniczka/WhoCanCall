# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

Changes that alter the text of the matrix are marked with **Matrix format**. After such an update you have to approve your files again.

## [Unreleased]

The first version, planned as 0.1.0.

### Added

- Access matrix for controllers and minimal APIs on .NET 8 and later.
- Profiles: anonymous, signed in, one or more roles, claims and a user name.
- Support for `[Authorize]`, roles, policies, `[AllowAnonymous]`, `DefaultPolicy`, `FallbackPolicy` and `IAuthorizationRequirementData`.
- The result `?` with a reason when access cannot be determined.
- `VerifyAsync` compares the matrix with an approved file and describes the changes.
- `AssertEveryEndpointIsDecidedAsync` finds endpoints without an access decision.
- `Exclude` and `Label` for endpoints that need special treatment.

[Unreleased]: https://github.com/MaciejWozniczka/WhoCanCall/commits/main
