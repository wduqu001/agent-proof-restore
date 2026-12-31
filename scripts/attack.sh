#!/bin/sh
# Attacks the agent role on Floci, a local AWS emulator. Neither container has a network, the Docker socket or your files:
# the attacker shares only the emulator's loopback, and reads one bundled script and the synthesized template.
set -eu
cd "$(dirname "$0")/.."

FLOCI='floci/floci@sha256:a1e100040c3930a17ac3cf475a26688bd9c11b87ddfed37a3064259312338687' # 2.7.0
NODE='node:24-bookworm@sha256:e7add2a490bb17d97b485b8641bd88455fff7839ade0f5eba493c3508124d413'
name="apr-floci-$$"
out="$PWD/cdk.out/attack"

npm run --silent synth
mkdir -p "$out"
cp cdk.out/AgentProofRestore.template.json "$out/template.json"
node_modules/.bin/esbuild scripts/attack.ts --bundle --platform=node --target=node24 --log-level=warning --outfile="$out/attack.js"

trap 'docker rm -f -v "$name" >/dev/null 2>&1' EXIT
trap 'exit 130' INT TERM
docker run -d --name "$name" --network none --user 1001:0 --cap-drop ALL --security-opt no-new-privileges \
  --memory 1g --pids-limit 256 \
  -e FLOCI_SERVICES_IAM_ENFORCEMENT_ENABLED=true -e FLOCI_SERVICES_RDS_MOCK=true -e FLOCI_SERVICES_UI_ENABLED=false \
  "$FLOCI" >/dev/null

status=0
docker run --rm --network "container:$name" --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges --read-only \
  --memory 1g --pids-limit 256 -v "$out:/attack:ro" "$NODE" node /attack/attack.js /attack/template.json || status=$?
if [ "$status" -ne 0 ]; then docker logs "$name" 2>&1 | tail -20 >&2; fi
exit "$status"
