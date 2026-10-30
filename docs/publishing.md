# Publish on GitHub

Repository destination: `Austinfregs/detection-evidence-kit`.
These instructions cover first publication and subsequent alpha releases. Check the
actual remote repository and commit before publishing; local preparation alone does
not establish that a remote release exists.

## Before publication

Read and understand the implementation, run the demo and tests, review the MIT licence
and proposed author/maintainer attribution, and inspect the files for private content.
The source package contains only newly written code/docs and synthetic fixtures, not
any uploaded research document. Verify this yourself before making it public.

The included MIT licence is the proposed licence for this new project. Publication
under it grants others broad use, modification and redistribution rights subject to
its terms. It does not relicense third-party tools or material you do not own.

## Command-line route

Use Git and GitHub CLI (`gh`) on your own computer. Open a terminal inside the extracted
`detection-evidence-kit` directory, not its parent directory.

```bash
python -m unittest discover -s tests -v
python -m detection_evidence demo --out reports/my-first-demo
gh auth login
gh api user --jq .login
```

Confirm the displayed account is the intended owner. These commands authenticate in
your browser/terminal; do not paste a personal access token into a chat or source file.

Initialise local Git only if this directory is not already a repository:

```bash
git init -b main
git add .
git diff --cached --stat
git diff --cached
```

Review all staged content. If Git needs author identity, configure your name and a
GitHub-provided no-reply email from your own account settings. Do not invent historical
commit dates or use someone else's identity. Then commit and publish:

```bash
git commit -m "Initial alpha: detection evidence correlation and review"
gh repo create Austinfregs/detection-evidence-kit --public --source=. --remote=origin --push --description "Offline toolkit for correlating controlled security tests with alerts and recording human review."
```

**The `--public` command publishes the staged project for anyone to view.** Execute it
only after your review. Use a different repo name when the proposed one is already
occupied. To review privately first, use `--private` instead and only change visibility
when ready; private hosting is not a public open-source release.

The CLI supports creating a remote from `--source` and pushing with `--push`:
https://cli.github.com/manual/gh_repo_create

## Browser route

On GitHub choose **New repository**, enter `detection-evidence-kit`, choose visibility,
and leave the initial README/licence/gitignore options unselected because they are
already in the package. Create the repository and use **Add file > Upload files** to
upload the extracted project contents—not the ZIP file itself.

Check that `.github/`, `.gitignore` and `.gitattributes` are present; hidden files can
be missed by file pickers. Use the command-line route if folder upload does not preserve
the structure. Never include `local-data/`, generated private reports or credentials.

## After the first push

Verify that the README, licence and example command work from a clean clone. Wait for
actual GitHub Actions results before calling the cross-platform matrix validated.
Enable private vulnerability reporting and review repository collaboration settings.

After local review and successful CI, create an **alpha/pre-release**, not a stable
production release. For example, while in the correct repository:

```bash
gh release create v0.1.0a1 --target main --prerelease --title "Detection Evidence Kit 0.1.0 alpha" --notes-file docs/release-notes.md
```

This is a separate publication action. Check the actual current `main` commit before
running it. Do not backdate the release. Update CITATION.cff with the real repository
URL and actual release date only after publication; do not add an invented DOI.

GitHub licensing guidance:
https://docs.github.com/articles/licensing-a-repository

MIT reference text:
https://choosealicense.com/licenses/mit/
