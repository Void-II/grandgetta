# Subscription rescue (GrandRescue)

If the primary server goes down, users' subscriptions stay alive on a
backup Grandgetta server — only when **both admins** agreed. Default: off.

## How it works

1. Both admins enable "Subscription rescue" in the panel; one takes the
   `primary` role, the other `backup`, each entering the peer's HTTPS URL.
2. The primary creates an invite code (one-time, 15 minutes) and gives
   it to the backup admin out-of-band. The backup enters it and accepts.
   No data has moved before this point.
3. Every 15 minutes the primary pushes a minimal snapshot: only each
   user's token **SHA-256 hash**, name, volume, usage, expiry and
   disabled flag. Raw tokens, UUIDs and config keys never leave.
4. The backup health-checks the primary every minute with an
   HMAC-signed ping. After the configured consecutive failures
   (default 3), rescue activates: users authenticate on the backup with
   their existing subscription token and get the backup's own configs.
5. Two consecutive successful pings stand rescue down automatically.

## The backup admin sets the caps

- Max rescued users, rescue GB per user and rescue days are the backup
  admin's own limits; an oversized snapshot is refused.
- Rescue volume never exceeds the user's remaining subscription.

## Revoke

Either admin can revoke at any moment: it takes effect locally at once,
unpairs, drops rescued users and notifies the peer best-effort. Even if
the notification never arrives, later signed requests from the old peer
are refused.

## Security

- Peer URL must be HTTPS (HTTP only for loopback simulation). Private /
  metadata IP literals are rejected.
- Every peer request is HMAC-SHA256 signed with timestamp + nonce;
  stale (>5 min) or replayed requests are rejected.
- The shared secret lives only on the two servers (0600 file) and is
  never returned by any API; the panel shows only a short fingerprint.
- The "drill: simulate down" button is for testing, auto-expires in
  one hour, and is labelled as a drill in the panel status.

## Honest limits

Rescue keeps the subscription and the backup's configs alive; it does
not move live traffic off the primary, and if both servers are down
there is nothing to rescue with. Usage on the backup is not reported
back to the primary.
