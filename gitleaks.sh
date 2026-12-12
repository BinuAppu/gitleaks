
#!/usr/bin/env bash

set -uo pipefail

# ==========================================
# GitHub Public Repository Secret Audit
# ==========================================

BASE_DIR="$PWD"
REPOS_DIR="$BASE_DIR/repos"
SECRETS_DIR="$BASE_DIR/secrets"
REPORTS_DIR="$BASE_DIR/reports"

JSON_REPORT="$SECRETS_DIR/All_Repo_Secrets.json"
HTML_REPORT="$REPORTS_DIR/GitHub_Secret_Audit.html"
REPO_LIST="$BASE_DIR/repositories.txt"

# ==========================================
# Check prerequisites
# ==========================================

for cmd in gh git jq gitleaks python3; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[-] Missing dependency: $cmd"
        exit 1
    fi
done

if ! gh auth status >/dev/null 2>&1; then
    echo "[-] GitHub CLI is not authenticated."
    echo "Run: gh auth login"
    exit 1
fi

# ==========================================
# User input
# ==========================================

echo "=========================================="
echo " GitHub Public Repository Secret Audit"
echo "=========================================="

echo "[?] Choose a mode:"
echo "    1) Fresh search  - search GitHub by keyword and clone results"
echo "    2) Existing repos - use repos already cloned in a local folder"
read -rp "[?] Enter 1 or 2: " MODE

KEYWORD=""

case "$MODE" in
    1)
        read -rp "[?] Enter repository search keyword: " KEYWORD

        if [[ -z "$KEYWORD" ]]; then
            echo "[-] Search keyword cannot be empty."
            exit 1
        fi

        echo
        echo "[+] Search keyword: $KEYWORD"

        mkdir -p "$REPOS_DIR" "$SECRETS_DIR" "$REPORTS_DIR"
        echo "[+] Created audit directories."

        echo "[+] Searching GitHub public repositories..."

        if ! gh search repos "$KEYWORD" \
            --visibility public \
            --limit 1000 \
            --json fullName,url \
            > "$BASE_DIR/search_results.json"; then
            echo "[-] GitHub repository search failed."
            exit 1
        fi

        jq -r '.[].url' "$BASE_DIR/search_results.json" \
            | sort -u > "$REPO_LIST"

        TOTAL=$(wc -l < "$REPO_LIST")

        echo "[+] Found $TOTAL public repositories."

        if [[ "$TOTAL" -eq 0 ]]; then
            echo "[-] No repositories found."
            exit 0
        fi
        ;;

    2)
        read -rp "[?] Enter path to existing folder of cloned repos: " EXISTING_DIR

        if [[ -z "$EXISTING_DIR" || ! -d "$EXISTING_DIR" ]]; then
            echo "[-] Folder not found: $EXISTING_DIR"
            exit 1
        fi

        read -rp "[?] Enter a label for this run (used in report filenames/keyword field): " KEYWORD

        if [[ -z "$KEYWORD" ]]; then
            KEYWORD="existing-folder-scan"
        fi

        REPOS_DIR="$EXISTING_DIR"
        mkdir -p "$SECRETS_DIR" "$REPORTS_DIR"
        echo "[+] Using existing repos in: $REPOS_DIR"

        # Each immediate subdirectory under EXISTING_DIR that looks like a
        # git repo (mirror or normal clone) is treated as one repository.
        # We don't have an original GitHub URL for these, so we derive a
        # best-effort owner/repo label from the folder name instead.
        : > "$REPO_LIST"

        while IFS= read -r -d '' dir; do
            if git -C "$dir" rev-parse --git-dir >/dev/null 2>&1; then
                echo "$dir" >> "$REPO_LIST"
            fi
        done < <(find "$REPOS_DIR" -mindepth 1 -maxdepth 1 -type d -print0 | sort -z)

        TOTAL=$(wc -l < "$REPO_LIST")

        echo "[+] Found $TOTAL existing repository folders."

        if [[ "$TOTAL" -eq 0 ]]; then
            echo "[-] No git repositories found under $REPOS_DIR."
            exit 0
        fi
        ;;

    *)
        echo "[-] Invalid selection. Enter 1 or 2."
        exit 1
        ;;
esac

# ==========================================
# Initialize consolidated JSON
# ==========================================

echo "[]" > "$JSON_REPORT"

SUCCESS=0
FAILED=0
SCANNED=0

# ==========================================
# Clone and scan repositories
# ==========================================

while IFS= read -r ENTRY; do

    [[ -z "$ENTRY" ]] && continue

    if [[ "$MODE" == "2" ]]; then
        # ENTRY is a local folder path to an already-cloned repo
        CLONE_DIR="$ENTRY"
        URL=""

        # Try to recover an owner/repo name: from a git remote if present,
        # otherwise fall back to the folder name itself.
        REMOTE_URL=$(git -C "$CLONE_DIR" remote get-url origin 2>/dev/null || true)

        if [[ -n "$REMOTE_URL" ]]; then
            FULL_NAME="${REMOTE_URL#https://github.com/}"
            FULL_NAME="${FULL_NAME#git@github.com:}"
            FULL_NAME="${FULL_NAME%.git}"
            OWNER="${FULL_NAME%%/*}"
            REPO="${FULL_NAME#*/}"
            URL="$REMOTE_URL"
        else
            OWNER="local"
            REPO="$(basename "$CLONE_DIR")"
        fi

        SAFE_NAME=$(printf '%s' "${OWNER}_${REPO}" \
            | tr -cd '[:alnum:]_.-')

        SCAN_REPORT="$SECRETS_DIR/${SAFE_NAME}.json"

        echo
        echo "=========================================="
        echo "[+] Repository (existing): $OWNER/$REPO"
        echo "=========================================="
        echo "[+] Using existing clone at: $CLONE_DIR"

    else
        URL="$ENTRY"

        FULL_NAME="${URL#https://github.com/}"
        FULL_NAME="${FULL_NAME%.git}"

        OWNER="${FULL_NAME%%/*}"
        REPO="${FULL_NAME#*/}"

        SAFE_NAME=$(printf '%s' "${OWNER}_${REPO}" \
            | tr -cd '[:alnum:]_.-')

        CLONE_DIR="$REPOS_DIR/$SAFE_NAME"
        SCAN_REPORT="$SECRETS_DIR/${SAFE_NAME}.json"

        echo
        echo "=========================================="
        echo "[+] Repository: $OWNER/$REPO"
        echo "=========================================="

        # Clone repository as mirror
        if [[ ! -d "$CLONE_DIR" ]]; then

            if ! git clone --quiet --mirror "$URL" "$CLONE_DIR"; then
                echo "[-] Clone failed: $URL"
                FAILED=$((FAILED + 1))
                continue
            fi

        fi

        echo "[+] Clone successful."
    fi

    # Scan complete Git history.
    # Redaction is intentionally enabled.
    if ! gitleaks git "$CLONE_DIR" \
        --report-format json \
        --report-path "$SCAN_REPORT" \
        --exit-code 0; then

        echo "[-] Gitleaks scan failed: $OWNER/$REPO"
        FAILED=$((FAILED + 1))
        continue
    fi

    SUCCESS=$((SUCCESS + 1))
    SCANNED=$((SCANNED + 1))

    # Ensure valid JSON
    if [[ ! -s "$SCAN_REPORT" ]]; then
        echo "[]" > "$SCAN_REPORT"
    fi

    # Add repository ownership metadata
    jq --arg owner "$OWNER" \
       --arg repo "$REPO" \
       --arg full_name "$OWNER/$REPO" \
       --arg url "$URL" \
       'map(
          . + {
            owner: $owner,
            repository: $repo,
            full_repository: $full_name,
            repository_url: $url
          }
        )' "$SCAN_REPORT" > "$SCAN_REPORT.tmp"

    mv "$SCAN_REPORT.tmp" "$SCAN_REPORT"

    # Merge into consolidated report
    jq -s '.[0] + .[1]' \
        "$JSON_REPORT" "$SCAN_REPORT" \
        > "$JSON_REPORT.tmp"

    mv "$JSON_REPORT.tmp" "$JSON_REPORT"

    FINDINGS=$(jq 'length' "$SCAN_REPORT")

    echo "[+] Findings: $FINDINGS"

done < "$REPO_LIST"

# ==========================================
# Generate HTML report
# ==========================================

echo
echo "[+] Generating HTML report..."

python3 - "$JSON_REPORT" "$HTML_REPORT" "$KEYWORD" <<'PY'
import json
import sys
import html
from collections import Counter
from pathlib import Path

json_file, html_file, keyword = sys.argv[1:]

with open(json_file, encoding="utf-8") as f:
    findings = json.load(f)

def esc(value):
    return html.escape(str(value or "N/A"))

counts = Counter(
    x.get("RuleID", "Unknown")
    for x in findings
)

rows = []

for item in findings:
    rows.append(f"""
    <tr>
      <td>{esc(item.get('owner'))}</td>
      <td>
        <a href="{esc(item.get('repository_url'))}"
           target="_blank" rel="noopener noreferrer">
           {esc(item.get('full_repository'))}
        </a>
      </td>
      <td>{esc(item.get('RuleID'))}</td>
      <td>{esc(item.get('File'))}</td>
      <td>{esc(item.get('Commit'))}</td>
      <td>{esc(item.get('Author'))}</td>
      <td>{esc(item.get('Date'))}</td>
      <td>{esc(item.get('Secret'))}</td>
    </tr>
    """)

rule_rows = "".join(
    f"<tr><td>{esc(rule)}</td><td>{count}</td></tr>"
    for rule, count in counts.most_common()
)

document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GitHub Secret Audit Report</title>
<style>
body {{
    font-family: Arial, sans-serif;
    background: #f4f6f9;
    color: #202938;
    margin: 30px;
}}
h1 {{ color: #172554; }}
.card {{
    background: white;
    padding: 20px;
    border-radius: 9px;
    margin-bottom: 20px;
}}
.stats {{
    display: flex;
    gap: 20px;
    flex-wrap: wrap;
}}
.stat {{
    background: #e8efff;
    padding: 18px;
    border-radius: 8px;
    min-width: 140px;
}}
.stat strong {{
    display: block;
    font-size: 28px;
}}
input {{
    padding: 11px;
    width: 100%;
    max-width: 450px;
    border: 1px solid #ccc;
    border-radius: 5px;
    margin-bottom: 15px;
}}
table {{
    width: 100%;
    border-collapse: collapse;
    background: white;
    font-size: 13px;
}}
th, td {{
    padding: 12px;
    border: 1px solid #e5e7eb;
    text-align: left;
    overflow-wrap: anywhere;
}}
th {{
    background: #172554;
    color: white;
    position: sticky;
    top: 0;
}}
tr:nth-child(even) {{ background: #f8fafc; }}
.redacted {{
    color: #b45309;
    font-weight: bold;
}}
a {{ color: #1d4ed8; }}
</style>
</head>
<body>

<h1>GitHub Public Repository Secret Audit</h1>

<div class="card">
<p><b>Search keyword:</b> {esc(keyword)}</p>
<p><b>Report generated:</b> {esc(__import__('datetime').datetime.now().astimezone().isoformat())}</p>

<div class="stats">
<div class="stat">
<strong>{len(findings)}</strong>
Total Findings
</div>
<div class="stat">
<strong>{len(set(x.get('full_repository') for x in findings))}</strong>
Affected Repositories
</div>
<div class="stat">
<strong>{len(set(x.get('owner') for x in findings))}</strong>
Repository Owners
</div>
</div>
</div>

<div class="card">
<h2>Findings by Detection Rule</h2>
<table>
<tr><th>Rule</th><th>Count</th></tr>
{rule_rows}
</table>
</div>

<div class="card">
<h2>Detailed Findings</h2>
<input type="text" id="filter"
placeholder="Search owner, repository, file, rule or author..."
onkeyup="filterRows()">

<table id="findings">
<thead>
<tr>
<th>Owner</th>
<th>Repository</th>
<th>Detection Rule</th>
<th>File</th>
<th>Commit</th>
<th>Author</th>
<th>Date</th>
<th>Secret Value</th>
</tr>
</thead>
<tbody>
{"".join(rows)}
</tbody>
</table>
</div>

<script>
function filterRows() {{
    let value = document.getElementById("filter")
        .value.toLowerCase();

    document.querySelectorAll("#findings tbody tr")
        .forEach(row => {{
            row.style.display =
                row.innerText.toLowerCase().includes(value)
                ? "" : "none";
        }});
}}
</script>

</body>
</html>
"""

Path(html_file).write_text(document, encoding="utf-8")

print("[+] HTML report generated:", html_file)
PY

# ==========================================
# Final summary
# ==========================================

TOTAL_FINDINGS=$(jq 'length' "$JSON_REPORT")

echo
echo "=========================================="
echo "         AUDIT COMPLETED"
echo "=========================================="
echo "Keyword             : $KEYWORD"
echo "Repositories found  : $TOTAL"
echo "Successfully scanned: $SUCCESS"
echo "Failed              : $FAILED"
echo "Total findings      : $TOTAL_FINDINGS"
echo
echo "Repositories        : $REPOS_DIR"
echo "Individual reports  : $SECRETS_DIR"
echo "Consolidated JSON   : $JSON_REPORT"
echo "HTML report         : $HTML_REPORT"
echo "=========================================="

