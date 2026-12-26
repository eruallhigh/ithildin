#!/usr/bin/env sh
set -eu

REPO="eruallhigh/ithildin"
VERSION="${ITHILDIN_VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dir)
      INSTALL_DIR="$2"
      shift 2
      ;;
    --version)
      VERSION="$2"
      shift 2
      ;;
    *)
      echo "error: unknown argument: $1 (usage: install.sh [--dir PATH] [--version TAG])" >&2
      exit 1
      ;;
  esac
done

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  linux|darwin) ;;
  *)
    echo "error: unsupported OS: $OS" >&2
    exit 1
    ;;
esac

case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "error: unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1 || true)"
  if [ -z "$TAG" ]; then
    EFFECTIVE_URL="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" || true)"
    case "$EFFECTIVE_URL" in
      */tag/v*) TAG="${EFFECTIVE_URL##*/}" ;;
    esac
  fi
  if [ -z "$TAG" ]; then
    echo "error: could not resolve latest release tag for ${REPO}" >&2
    exit 1
  fi
else
  TAG="$VERSION"
fi

VER_NUM="${TAG#v}"
ARCHIVE="ithildin_${VER_NUM}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ithildin ${TAG} (${OS}/${ARCH})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

(
  cd "$TMP_DIR"
  EXPECTED="$(grep " ${ARCHIVE}\$" checksums.txt | awk '{print $1}')"
  if [ -z "$EXPECTED" ]; then
    echo "error: checksum entry not found for ${ARCHIVE}" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
  else
    ACTUAL="$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')"
  fi
  if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "error: checksum mismatch for ${ARCHIVE}" >&2
    exit 1
  fi
)

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR" ithildin
mkdir -p "${INSTALL_DIR}"
install -m 0755 "${TMP_DIR}/ithildin" "${INSTALL_DIR}/ithildin"
echo "Installed ithildin ${TAG} to ${INSTALL_DIR}/ithildin"
