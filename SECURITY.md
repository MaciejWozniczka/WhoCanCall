# Security policy

## What counts as a vulnerability

WhoCanCall helps teams find endpoints that are open by mistake. The most serious bug is a **false `OK`, `401` or `403`**: the matrix shows a certain result, and the application behaves differently. Please report it privately if it is not one of the [known limitations](README.md#what-it-cannot-see).

A `?` where a certain result is possible is not a vulnerability. Report it as a normal [issue](https://github.com/MaciejWozniczka/WhoCanCall/issues/new/choose).

## How to report

Use [private vulnerability reporting](https://github.com/MaciejWozniczka/WhoCanCall/security/advisories/new). Do not open a public issue.

Please include:

- the version of WhoCanCall and .NET,
- the authorization configuration of the endpoint,
- the result in the matrix and the real answer of the application.

Do not include real tokens, passwords or user data.

## Supported versions

Only the latest version gets security fixes.
