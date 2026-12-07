#!/bin/sh
# Reload the validated active profile without restarting the dashboard.
exec python3 "$(dirname "$0")/sub_manager.py" --reload
