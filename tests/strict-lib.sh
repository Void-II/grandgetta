#!/usr/bin/env bash
# Grandgetta test strictness classification (sourced by tests/*.sh).
#
# GG_STRICT=1 (intended for CI): a MANDATORY operational check/group
# that cannot run is a FAIL (nonzero exit), never a silent SKIP with a
# green summary. Without GG_STRICT the same situation is reported as
# SKIP-MANDATORY / DEGRADED -- explicitly NOT full operational
# success -- but does not fail a local run that lacks the tool.
# OPTIONAL skips (a feature/input that is genuinely not configured,
# e.g. no GG_CLIENT_LINK to a server you own, no backup passphrase)
# stay SKIP-OPTIONAL in both modes, always with the reason printed.
#
# Traffic labelling (GG-50): panel HTTP checks are labelled
# "panel-http" and prove only that the panel answers on loopback;
# they never prove VPN tunnel traffic. Only checks that push real
# bytes through an engine inbound/outbound are labelled
# "tunnel-traffic". Config-construction checks are labelled
# "config-construction" and prove nothing about live traffic.
gg_strict() { [ "${GG_STRICT:-0}" = "1" ]; }

# gg_mandatory_skip <name> <reason>
# Prints the classified skip. Returns 1 in strict mode (caller must
# fail), 0 otherwise (caller may continue, run is degraded).
gg_mandatory_skip() {
  if gg_strict; then
    printf 'FAIL %s -- GG_STRICT=1: mandatory operational check cannot run: %s\n' "$1" "$2"
    return 1
  fi
  printf 'SKIP-MANDATORY %s -- %s (DEGRADED: not operational success; set GG_STRICT=1 to fail on this)\n' "$1" "$2"
  return 0
}

# gg_optional_skip <name> <reason> -- genuinely optional, reason required.
gg_optional_skip() {
  printf 'SKIP-OPTIONAL %s -- %s\n' "$1" "$2"
  return 0
}
