# Agent Instructions

Guidance for AI coding agents (and humans) working in this repository. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the development setup.

## Tooling

- Dependencies are managed with `uv`. Run tests with `uv run pytest`.
- Lint, format and type check with `prek run --files <files>` (or
  `--all-files`). This runs ruff, mypy and the other hooks CI runs.
- `prek` is not a project dependency, so `uv sync` does not install it. The
  dev container sets everything up through `scripts/setup.sh`. Outside the dev
  container, run `scripts/setup.sh` from the repository root (it installs
  `uv`, `prek` and the npm packages, syncs all dependency groups and installs
  the git hooks), or at least install `prek` with `uv tool install prek`.
- The installed git hooks run the lint hooks on commit and check the commit
  message against conventional commits (`commitlint`, which needs the npm
  packages).

## No suppressions

- Never add `# type: ignore`, in production code or tests. Fix the underlying
  type issue instead.
- Avoid `# noqa`. Fix the lint issue where possible; if a suppression is
  unavoidable, scope it to the specific rule (e.g. `# noqa: S105`), never bare.

## Test conventions

These come from review feedback. Follow them for any new or changed test.
[This repository](#this-repository) lists the fixtures and patterns specific
to this library.

### No suppressions in tests

- Don't use `# type: ignore` in tests. Patch methods with
  `monkeypatch.setattr` instead of assigning mocks onto them, and keep a
  reference to the mock (for example from a fixture that returns it) so you can
  assert on it without `attr-defined` ignores.
- Avoid `# noqa` comments where possible. For example, to avoid `PLR2004`, use
  `assert mock.await_args_list == [call(), call()]` rather than
  `assert mock.await_count == 2`.
- Don't use private imports such as `unittest.mock._Call`, even just for type
  hints. Use `list[Any]` or similar instead.

### Mocking

- Use `monkeypatch.setattr`, not `patch.object`.
- Use `AsyncMock` (with `side_effect` when it must do something) and
  `assert_awaited_once()` / `assert_not_awaited()` rather than `nonlocal` call
  counters.

### Shared constants and fixtures

- A value used by more than one test file belongs in `tests/const.py`. Use
  those constants rather than repeating their literal values or defining local
  copies. Values used only in one file stay as constants at the top of that
  file.
- A fixture used by more than one test file belongs in `tests/conftest.py`.
  Check there before writing a new one, and don't redefine a local copy of a
  shared fixture.
- A file-specific fixture can build on a shared one by requesting it, adding
  only its own setup.
- Don't add a fixture that only wraps a one-line call.

### Fixture files

- Put realistic responses in files under `tests/fixtures/<area>/` rather than
  in inline strings, and load them with a small helper.
- Never invent a "real" origin. JSON has no comments, so note where a response
  came from (trimmed from a real device, or a minimal stand-in) in the test
  that loads it.
- Keep a short snippet inline when the snippet itself is the test case, for
  example an empty or malformed response in a parametrized error test. Keep
  small builder helpers that vary a field or two per test inline.

### Structure

- Use `@pytest.mark.parametrize` where tests differ only in their inputs and
  expected outputs, rather than writing near-duplicate test functions. Give
  each case a `pytest.param(..., id="kebab-case")`.
- No `if` statements in tests. Don't branch on a parameter or result inside a
  test body. List the expected values explicitly (for example an
  `expected_calls` parameter compared with `==`), or split the test.
- Put module constants, helper functions and fixtures at the top of the file,
  before the first test, rather than between tests.
- Tests must not depend on the machine they run on. For example, when freezing
  the time, make the local timezone UTC too, so the tests pass outside UTC.

### Style

- Name fake functions after the method they replace, with no leading
  underscore.

## This repository

- Tests are plain functions; async code is run with `asyncio.run(...)` inside
  them.
- `tests/conftest.py` holds the shared fixtures (`base_url`) and lightweight
  async HTTP fakes.
- Router responses live under `tests/fixtures/sercomm/`,
  `tests/fixtures/sjcl/` and `tests/fixtures/ultrahub/`.
- Ruff caps tests at 5 arguments (`PLR0913`/`PLR0917`). Get under it by moving
  shared setup into a fixture or combining parameters, not by suppressing the
  rule.
