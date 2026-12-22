#
# Copyright (c) 2026-2026, FusionAuth, All Rights Reserved
#

cd $(dirname "$0")

# Builds need to work on public GHA runners and non-public
if docker compose version > /dev/null 2>&1; then
  # Public GHA command
  compose="docker compose"
elif command -v docker-compose > /dev/null 2>&1; then
  # mise command
  compose="docker-compose"
else
  echo "Neither 'docker compose' nor 'docker-compose' is available"
  exit 1
fi

isFusionAuthReady () {
  $compose logs fusionauth 2>&1 | grep -Fq 'Completed [POST] request to [/api/user/registration/00000000-0000-0000-0000-000000000008]'
}

max_retries=20
i=1
while [ "$i" -le "$max_retries" ]; do
  echo -n "[$i/$max_retries] Waiting for FusionAuth server to start... "

  if isFusionAuthReady; then
    echo "READY"
    exit 0
  fi

  echo "NOT READY"
  sleep 5
  i=$((i + 1))
done

exit 1
