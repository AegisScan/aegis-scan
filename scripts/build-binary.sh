#!/usr/bin/env bash
# Builds a standalone, dependency-free binary using Node's Single Executable
# Application (SEA) feature. Output has the full Node runtime embedded --
# users do NOT need Node or npm installed to run it.
#
# Usage: ./scripts/build-binary.sh [output-name]
# Run on each target OS you want to ship for (Linux/macOS/Windows) --
# SEA does not cross-compile.

set -euo pipefail

OUTPUT_NAME="${1:-aegis-scan-bin}"
DIST_DIR="dist-bundle"

echo "1/5 Building TypeScript..."
npm run build --silent

echo "2/5 Bundling to single CJS file with esbuild..."
mkdir -p "$DIST_DIR"
npx esbuild src/index.ts --bundle --platform=node --target=node20 --format=cjs \
  --outfile="$DIST_DIR/aegis-scan.cjs"

echo "3/5 Generating SEA blob..."
cat > sea-config.json << EOF
{
  "main": "$DIST_DIR/aegis-scan.cjs",
  "output": "$DIST_DIR/sea-prep.blob",
  "disableExperimentalSEAWarning": true
}
EOF
node --experimental-sea-config sea-config.json

echo "4/5 Copying node binary and injecting blob..."
cp "$(command -v node)" "$DIST_DIR/$OUTPUT_NAME"
chmod +w "$DIST_DIR/$OUTPUT_NAME"

# Sentinel fuse value is fixed by Node -- do not change.
npx postject "$DIST_DIR/$OUTPUT_NAME" NODE_SEA_BLOB "$DIST_DIR/sea-prep.blob" \
  --sentinel-fuse NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2 \
  $( [ "$(uname)" = "Darwin" ] && echo "--macho-segment-name NODE_SEA" )

chmod +x "$DIST_DIR/$OUTPUT_NAME"

echo "5/5 Done: $DIST_DIR/$OUTPUT_NAME"
echo "NOTE: do not run 'strip' on this binary -- it corrupts the embedded blob."
