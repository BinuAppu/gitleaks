#!/usr/bin/env bash

# GitHub repository secret audit
# Downloads full working copies, scans current files and Git history.
# Use only against repositories you are authorised to audit.

set -uo pipefail

BASE_DIR="${PWD}"
REPOS_DIR="$BASE_DIR/repos"
SECRETS_DIR="$BASE_DIR/secrets"
REPORTS_DIR="$BASE_DIR/reports"
JSON_REPORT="$SECRETS_DIR/All_Repo_Secrets.json"
HTML_REPORT="$REPORTS_DIR/GitHub_Secret_Audit.html"
REPO_LIST="$BASE_DIR/repositories.txt"

for cmd in gh git jq gitleaks python3; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[-] Missing dependency: $cmd" >&2
        exit 1
    fi
done

# gh authentication is needed only for GitHub search mode.
mkdir -p "$REPOS_DIR" "$SECRETS_DIR" "$REPORTS_DIR"

echo "=========================================="
echo " GitHub Repository Secret Audit"
echo "=========================================="
echo "1) Fresh search - search GitHub and download repositories"
echo "2) Existing repos - scan repositories already on disk"
read -rp "[?] Enter 1 or 2: " MODE
KEYWORD=""

case "$MODE" in
    1)
        if ! gh auth status >/dev/null 2>&1; then
            echo "[-] GitHub CLI is not authenticated. Run: gh auth login" >&2
            exit 1
        fi
        read -rp "[?] Enter repository search keyword: " KEYWORD
        if [[ -z "$KEYWORD" ]]; then
            echo "[-] Search keyword cannot be empty." >&2
            exit 1
        fi
        echo "[+] Searching public repositories for: $KEYWORD"
        if ! gh search repos "$KEYWORD" --visibility public --limit 1000 --json fullName,url > "$BASE_DIR/search_results.json"; then
            echo "[-] GitHub repository search failed." >&2
            exit 1
        fi
        jq -r '.[].url' "$BASE_DIR/search_results.json" | sort -u > "$REPO_LIST"
        TOTAL=$(wc -l < "$REPO_LIST")
        echo "[+] Found $TOTAL repositories."
        ;;
    2)
        read -rp "[?] Enter path to folder containing repositories: " EXISTING_DIR
        if [[ -z "$EXISTING_DIR" || ! -d "$EXISTING_DIR" ]]; then
            echo "[-] Folder not found: $EXISTING_DIR" >&2
            exit 1
        fi
        read -rp "[?] Enter a label for this audit: " KEYWORD
        KEYWORD=${KEYWORD:-existing-folder-scan}
        REPOS_DIR="$(cd "$EXISTING_DIR" && pwd)"
        : > "$REPO_LIST"
        # Find normal clones and bare/mirror repositories, including nested repos.
        while IFS= read -r -d '' gitdir; do
            repo_dir="${gitdir%/.git}"
            if [[ "$gitdir" == "$repo_dir/.git" ]]; then
                printf '%s\n' "$repo_dir" >> "$REPO_LIST"
            fi
        done < <(find "$REPOS_DIR" -type d -name .git -prune -print0)
        while IFS= read -r -d '' candidate; do
            if [[ -f "$candidate/HEAD" && -d "$candidate/objects" && -d "$candidate/refs" ]] && git --git-dir="$candidate" rev-parse --is-bare-repository >/dev/null 2>&1; then
                printf '%s\n' "$candidate" >> "$REPO_LIST"
            fi
        done < <(find "$REPOS_DIR" -mindepth 1 -type d -print0)
        sort -u -o "$REPO_LIST" "$REPO_LIST"
        TOTAL=$(wc -l < "$REPO_LIST")
        echo "[+] Found $TOTAL Git repositories."
        ;;
    *)
        echo "[-] Invalid selection. Enter 1 or 2." >&2
        exit 1
        ;;
esac

if [[ "$TOTAL" -eq 0 ]]; then
    echo "[-] No repositories to scan."
    exit 0
fi

echo '[]' > "$JSON_REPORT"
SUCCESS=0
FAILED=0

# Temporary worktrees are used when the input is a bare/mirror repository.
TMP_ROOT=$(mktemp -d "$BASE_DIR/.secret-audit-tmp.XXXXXX")
cleanup() { rm -rf "$TMP_ROOT"; }
trap cleanup EXIT INT TERM

while IFS= read -r ENTRY; do
    [[ -z "$ENTRY" ]] && continue
    SOURCE_DIR=""
    URL=""

    if [[ "$MODE" == "1" ]]; then
        URL="$ENTRY"
        # Derive owner/repository safely from the GitHub URL.
        FULL_NAME="${URL#https://github.com/}"
        FULL_NAME="${FULL_NAME#http://github.com/}"
        FULL_NAME="${FULL_NAME%.git}"
        FULL_NAME="${FULL_NAME%/}"
        OWNER="${FULL_NAME%%/*}"
        REPO="${FULL_NAME#*/}"
        SAFE_NAME=$(printf '%s' "${OWNER}_${REPO}" | tr -cd '[:alnum:]_.-')
        CLONE_DIR="$REPOS_DIR/$SAFE_NAME"

        echo
        echo "[+] Repository: $OWNER/$REPO"
        if [[ -e "$CLONE_DIR/.git" || -f "$CLONE_DIR/.git" ]]; then
            echo "[+] Existing working clone found; updating it."
            if ! git -C "$CLONE_DIR" fetch --prune --tags origin '+refs/heads/*:refs/remotes/origin/*'; then
                echo "[-] Fetch failed: $URL"
                FAILED=$((FAILED + 1)); continue
            fi
            # Ensure all remote branches are represented locally for content scanning.
            git -C "$CLONE_DIR" remote set-head origin --auto >/dev/null 2>&1 || true
            git -C "$CLONE_DIR" checkout -f "$(git -C "$CLONE_DIR" symbolic-ref --quiet --short refs/remotes/origin/HEAD 2>/dev/null | sed 's#^origin/##')" >/dev/null 2>&1 || true
            git -C "$CLONE_DIR" pull --ff-only origin HEAD >/dev/null 2>&1 || true
        else
            if [[ -e "$CLONE_DIR" ]]; then
                echo "[-] Target exists but is not a normal clone: $CLONE_DIR"
                FAILED=$((FAILED + 1)); continue
            fi
            # No --depth: preserve full commit history. --no-single-branch fetches all branches.
            if ! git clone --quiet --no-single-branch --origin origin "$URL" "$CLONE_DIR"; then
                echo "[-] Clone failed: $URL"
                FAILED=$((FAILED + 1)); continue
            fi
            git -C "$CLONE_DIR" fetch --quiet --prune --tags origin '+refs/heads/*:refs/remotes/origin/*' || {
                echo "[-] One or more refs could not be fetched: $URL"
                FAILED=$((FAILED + 1)); continue
            }
        fi
        SOURCE_DIR="$CLONE_DIR"
    else
        SOURCE_DIR="$ENTRY"
        if git -C "$SOURCE_DIR" rev-parse --is-bare-repository 2>/dev/null | grep -qx true; then
            OWNER="local"; REPO="$(basename "$SOURCE_DIR")"
            # A mirror has no working tree. Clone it locally into a temporary worktree
            # so the current checked-out files can be scanned as well.
            WORK_DIR="$TMP_ROOT/${REPO}_$RANDOM"
            if ! git clone --quiet "$SOURCE_DIR" "$WORK_DIR"; then
                echo "[-] Could not create temporary working copy from bare repo: $SOURCE_DIR"
                FAILED=$((FAILED + 1)); continue
            fi
            git -C "$WORK_DIR" fetch --quiet --all --tags "+refs/heads/*:refs/remotes/origin/*" || true
            SOURCE_DIR="$WORK_DIR"
        else
            OWNER="local"; REPO="$(basename "$SOURCE_DIR")"
            REMOTE_URL=$(git -C "$SOURCE_DIR" remote get-url origin 2>/dev/null || true)
            if [[ -n "$REMOTE_URL" ]]; then
                URL="$REMOTE_URL"
                FULL_NAME="${REMOTE_URL#https://github.com/}"
                FULL_NAME="${FULL_NAME#git@github.com:}"
                FULL_NAME="${FULL_NAME%.git}"
                if [[ "$FULL_NAME" == */* ]]; then OWNER="${FULL_NAME%%/*}"; REPO="${FULL_NAME#*/}"; fi
            fi
        fi
        SAFE_NAME=$(printf '%s' "${OWNER}_${REPO}" | tr -cd '[:alnum:]_.-')
        echo
        echo "[+] Existing repository: $OWNER/$REPO"
    fi

    SAFE_NAME=${SAFE_NAME:-$(printf '%s' "${OWNER}_${REPO}" | tr -cd '[:alnum:]_.-')}
    SCAN_REPORT="$SECRETS_DIR/${SAFE_NAME}.json"
    FILE_REPORT="$TMP_ROOT/${SAFE_NAME}_files.json"
    HISTORY_REPORT="$TMP_ROOT/${SAFE_NAME}_history.json"
    echo "[+] Working tree: $SOURCE_DIR"

    # Current files (including hidden files, excluding Git internals) scan.
    if ! gitleaks dir "$SOURCE_DIR" --report-format json --report-path "$FILE_REPORT" --exit-code 0; then
        echo "[-] Working-tree scan failed: $OWNER/$REPO"
        FAILED=$((FAILED + 1)); continue
    fi

    # Commit history scan. Full clone/fetch above ensures history is not shallow.
    if ! gitleaks git "$SOURCE_DIR" --report-format json --report-path "$HISTORY_REPORT" --exit-code 0; then
        echo "[-] Git-history scan failed: $OWNER/$REPO"
        FAILED=$((FAILED + 1)); continue
    fi

    [[ -s "$FILE_REPORT" ]] || echo '[]' > "$FILE_REPORT"
    [[ -s "$HISTORY_REPORT" ]] || echo '[]' > "$HISTORY_REPORT"

    # Combine both scans and label the finding source. Deduplicate identical
    # rule/file/commit/secret combinations where the two scans overlap.
    if ! jq -s '
      (.[0] | map(. + {ScanSource:"Working tree"})) as $files |
      (.[1] | map(. + {ScanSource:"Git history"})) as $history |
      ($files + $history) | unique_by([.RuleID, .File, .Commit, .Secret, .StartLine, .EndLine, .ScanSource])
    ' "$FILE_REPORT" "$HISTORY_REPORT" > "$SCAN_REPORT"; then
        echo "[-] Could not combine scan results: $OWNER/$REPO"
        FAILED=$((FAILED + 1)); continue
    fi

    jq --arg owner "$OWNER" --arg repo "$REPO" --arg full_name "$OWNER/$REPO" --arg url "$URL" \
       'map(. + {owner:$owner, repository:$repo, full_repository:$full_name, repository_url:$url})' \
       "$SCAN_REPORT" > "$SCAN_REPORT.tmp" && mv "$SCAN_REPORT.tmp" "$SCAN_REPORT"

    jq -s '.[0] + .[1]' "$JSON_REPORT" "$SCAN_REPORT" > "$JSON_REPORT.tmp" && mv "$JSON_REPORT.tmp" "$JSON_REPORT"
    FINDINGS=$(jq 'length' "$SCAN_REPORT")
    echo "[+] Findings: $FINDINGS"
    SUCCESS=$((SUCCESS + 1))
done < "$REPO_LIST"

python3 - "$JSON_REPORT" "$HTML_REPORT" "$KEYWORD" <<'PY'
import json, sys, html
from collections import Counter
from datetime import datetime
from pathlib import Path
json_file, html_file, keyword = sys.argv[1:]
with open(json_file, encoding='utf-8') as f:
    findings = json.load(f)
def esc(v): return html.escape(str(v if v is not None else 'N/A'))
counts = Counter(x.get('RuleID', 'Unknown') for x in findings)
rule_rows = ''.join(f'<tr><td>{esc(rule)}</td><td>{count}</td></tr>' for rule, count in counts.most_common())
rows = []
for x in findings:
    rows.append('<tr>' + ''.join([
        f'<td>{esc(x.get("owner"))}</td>',
        f'<td><a href="{esc(x.get("repository_url"))}" target="_blank" rel="noopener noreferrer">{esc(x.get("full_repository"))}</a></td>',
        f'<td>{esc(x.get("ScanSource"))}</td>', f'<td>{esc(x.get("RuleID"))}</td>',
        f'<td>{esc(x.get("File"))}</td>', f'<td>{esc(x.get("Commit"))}</td>',
        f'<td>{esc(x.get("Author"))}</td>', f'<td>{esc(x.get("Date"))}</td>',
        f'<td>{esc(x.get("Secret"))}</td>'
    ]) + '</tr>')
doc = f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>GitHub Secret Audit</title>
<style>body{{font-family:Arial,sans-serif;background:#f4f6f9;color:#202938;margin:28px}}h1{{color:#172554}}.card{{background:white;padding:18px;border-radius:9px;margin:16px 0;overflow:auto}}.stats{{display:flex;gap:16px;flex-wrap:wrap}}.stat{{background:#e8efff;padding:16px;border-radius:8px;min-width:130px}}.stat strong{{display:block;font-size:26px}}input{{padding:10px;width:min(450px,95%);margin-bottom:12px}}table{{width:100%;border-collapse:collapse;background:white;font-size:13px}}th,td{{padding:10px;border:1px solid #e5e7eb;text-align:left;overflow-wrap:anywhere}}th{{background:#172554;color:white;position:sticky;top:0}}tr:nth-child(even){{background:#f8fafc}}a{{color:#1d4ed8}}</style></head><body>
<h1>GitHub Repository Secret Audit</h1><div class="card"><p><b>Audit label:</b> {esc(keyword)}</p><p><b>Generated:</b> {esc(datetime.now().astimezone().isoformat())}</p><div class="stats"><div class="stat"><strong>{len(findings)}</strong>Total findings</div><div class="stat"><strong>{len(set(x.get('full_repository') for x in findings))}</strong>Affected repositories</div><div class="stat"><strong>{sum(1 for x in findings if x.get('ScanSource') == 'Working tree')}</strong>Working-tree detections</div><div class="stat"><strong>{sum(1 for x in findings if x.get('ScanSource') == 'Git history')}</strong>History detections</div></div><p>Secret values are redacted by Gitleaks.</p></div>
<div class="card"><h2>Findings by rule</h2><table><tr><th>Rule</th><th>Count</th></tr>{rule_rows}</table></div>
<div class="card"><h2>Detailed findings</h2><input id="filter" placeholder="Filter findings..." oninput="filterRows()"><table id="findings"><thead><tr><th>Owner</th><th>Repository</th><th>Scan source</th><th>Rule</th><th>File</th><th>Commit</th><th>Author</th><th>Date</th><th>Secret (redacted)</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<script>function filterRows(){{const q=document.getElementById('filter').value.toLowerCase();document.querySelectorAll('#findings tbody tr').forEach(r=>r.style.display=r.innerText.toLowerCase().includes(q)?'':'none')}}</script></body></html>'''
Path(html_file).write_text(doc, encoding='utf-8')
print('[+] HTML report generated:', html_file)
PY

TOTAL_FINDINGS=$(jq 'length' "$JSON_REPORT")
echo
echo "=========================================="
echo " AUDIT COMPLETED"
echo "=========================================="
echo "Audit label         : $KEYWORD"
echo "Repositories found  : $TOTAL"
echo "Successfully scanned: $SUCCESS"
echo "Failed              : $FAILED"
echo "Total findings      : $TOTAL_FINDINGS"
echo "Repositories        : $REPOS_DIR"
echo "Individual reports  : $SECRETS_DIR"
echo "Consolidated JSON   : $JSON_REPORT"
echo "HTML report         : $HTML_REPORT"
echo "=========================================="
