# GitHub Public Repository Secret Audit

A Bash script that scans GitHub repositories for exposed secrets using [gitleaks](https://github.com/gitleaks/gitleaks), and produces a consolidated JSON report plus a browsable HTML report.

## Prerequisites

The following tools must be installed and available on your `PATH`:

- [`gh`](https://cli.github.com/) (GitHub CLI) — authenticated via `gh auth login`
- `git`
- [`jq`](https://jqlang.github.io/jq/)
- [`gitleaks`](https://github.com/gitleaks/gitleaks)
- `python3`

The script checks for all of these at startup and exits with an error if any are missing, or if `gh` isn't authenticated.

## Usage

```bash
chmod +x gitleaks.sh
./gitleaks.sh
```

You'll be asked to choose a mode:

### 1. Fresh search

Searches public GitHub repositories by keyword, clones each result as a mirror, and scans it with gitleaks.

- Prompts for a search keyword
- Pulls up to 1000 matching public repos via `gh search repos`
- Clones each one into `./repos/`
- Runs gitleaks against the full git history of each clone

### 2. Existing repos

Reuses repositories you've already cloned locally instead of searching GitHub again.

- Prompts for the path to a folder containing your cloned repos (one repo per subfolder)
- Prompts for a label for this run (used in report naming)
- Only subfolders that are valid git repositories are scanned
- Owner/repo names are recovered from each repo's `origin` remote when available, or from the folder name otherwise

## Output

All output is written under the directory you run the script from:

| Path | Contents |
|---|---|
| `repos/` | Cloned repositories (fresh-search mode only) |
| `secrets/` | Per-repository gitleaks JSON findings |
| `secrets/All_Repo_Secrets.json` | Consolidated findings across all scanned repos |
| `reports/GitHub_Secret_Audit.html` | Searchable HTML summary report |
| `repositories.txt` | List of repos that were scanned |

## About the HTML report

The report includes:

- Summary stats (total findings, affected repositories, repository owners)
- A breakdown of findings by detection rule
- A searchable/filterable table of individual findings (owner, repo, rule, file, commit, author, date)

**Secret values are always redacted** in both the JSON and HTML reports (gitleaks `--redact` flag). This is intentional: the script is meant to tell you *where* a secret was exposed so it can be rotated and removed, not to surface the literal credential value. Treat any flagged finding as compromised and rotate it regardless of whether you can see the full value.

## Notes

- Fresh-search mode clones repos as bare mirrors (`git clone --mirror`), so the full commit history is scanned, including deleted branches/tags.
- Re-running fresh-search mode with the same keyword will skip re-cloning repos that already exist in `repos/`.
- A non-zero `FAILED` count in the final summary means some repos couldn't be cloned or scanned — check the console output above the summary for which ones and why.
