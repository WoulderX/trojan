#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/../.." && pwd)"
frontend_templates="$repo_root/frontend/templates"
backend_templates="$repo_root/backend/web/templates"

if [[ ! -d "$frontend_templates" ]]; then
  echo "frontend templates not found: $frontend_templates" >&2
  exit 1
fi

rm -rf "$backend_templates"
mkdir -p "$(dirname "$backend_templates")"
cp -R "$frontend_templates" "$backend_templates"
