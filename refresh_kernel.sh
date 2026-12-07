#!/bin/bash
# Do NOT source this script

cd $(dirname $(readlink -f $0))

docker compose restart

