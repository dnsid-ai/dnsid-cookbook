# Sourced by the scripts: installs the pinned dependencies (npm ci, install scripts off by .npmrc) unless they are
# already installed from this exact package-lock.json.
install_dependencies() {
  local want have
  want="$(node -e 'process.stdout.write(require("node:crypto").createHash("sha256").update(require("node:fs").readFileSync("package-lock.json")).digest("hex"))')"
  have="$(cat node_modules/.dnsid-lock-sha256 2> /dev/null || true)"
  [ "$want" = "$have" ] && return 0
  npm ci --no-audit --no-fund --loglevel=error
  printf '%s' "$want" > node_modules/.dnsid-lock-sha256
}
