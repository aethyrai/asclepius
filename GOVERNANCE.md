# Governance

This page says who decides, and how.

## Roles

| Role | Who | What they do |
|---|---|---|
| User | Any person who runs the tool | Reports problems and ideas. |
| Contributor | Any person who sends a change | Sends pull requests with a sign-off. |
| Maintainer | A member of the team in [MAINTAINERS.md](MAINTAINERS.md) | Reviews and merges changes, and cuts releases. |

The project is hosted by Aethyr Research. The maintainers have the final decision.

## How a decision is made

1. A change starts as an issue or a pull request.
2. The maintainers look for agreement in the discussion.
3. If there is no agreement, the maintainers decide. They write the reason in the issue.

## Who merges a change

While the project has one maintainer, a change by the maintainer merges when all checks pass. A change
by a contributor is reviewed by the maintainer. When a second maintainer joins, each change needs the
approval of a maintainer who is not its author.

## What a maintainer accepts

Each change follows [CONTRIBUTING.md](CONTRIBUTING.md). Some changes have more rules.

### A detection rule

- It has positive and negative fixtures, and the tests pass.
- Its pattern passes `asc validate`.
- It does not lower the precision tests.

See [docs/writing-packs.md](docs/writing-packs.md).

### An algorithm name for settings files

- The pull request names the document that shows what the name means.
- The status is correct: `vulnerable`, `weakened`, `safe`, `selector` or `neutral`.

### A control or a date

- A person read it in the primary document. A summary or an article is not sufficient.
- `docs/standards/` has a record: the address, the date, the SHA-256 of the file, and the quote with
  its page.
- A control that a scan gives no evidence for does not go in.

See [docs/standards/README.md](docs/standards/README.md).

### A change to an invariant

The tool is read-only, offline and fail-closed, and it states its coverage. A change to one of these
needs the agreement of all maintainers, and an issue that explains the reason.

## How a person becomes a maintainer

1. The person has sent good changes and good reviews for some months.
2. A maintainer proposes the person.
3. All maintainers agree.

A maintainer who is not active for a year can be removed from the team by the other maintainers.

## Changes to this page

A change to this page needs the agreement of all maintainers.
