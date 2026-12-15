# lofuse spec

lofuse shares a local directory with remote peers over an existing network (WireGuard, VPN,
LAN), in userspace, without admin rights. Linux and macOS.

## 1. Server

1.1 One lofuse server runs per user. It holds all shares and all mounts of that user.

1.2 There is nothing to install or enable. Any lofuse command starts the server in the background if
it is not running.

1.3 Commands talk to the server over a unix socket in a directory only the same user can open.
Commands are never reachable from the network.

1.4 The server listens for peers on one UDP port for all shares, by default a random port in the 50k
range. It listens only while there is at least one share.

1.5 User can set the port with `-p` flag and the address with `-b` flag when the first share is
created. If the server already listens on a different port, the command fails.

1.6 The server exits when no shares and no mounts are left.

1.7 The server does not survive a reboot. Shares and mounts are not restored.

## 2. Commands

2.1 Every command has a short form:

```
lofuse share     s    share a directory
lofuse invite    i    print a new code for a share
lofuse connect   c    mount a shared directory
lofuse list      ls   print all shares and mounts
lofuse peers     p    print the peers of a share
lofuse kick      k    disconnect a peer
lofuse revoke    r    cancel unused codes
lofuse attach    a    follow what happens on a share or mount
lofuse stop           stop a share or a mount
```

2.2 `lofuse stop` has no short form on purpose.

2.3 `lofuse` without a command does the same as `lofuse list`.

2.4 Commands that act on one share or mount (invite, peers, kick, revoke, attach, stop) take a
directory as an argument. Without it they use the current directory.

## 3. Sharing

3.1 User calls `lofuse share` in a directory to share it. The command prints one `port:code` line
and returns.

3.2 The code is 32 random bytes, base64 encoded. A peer needs it to join.

3.3 User can pass `--read` flag for a readonly share.

3.4 `lofuse invite` prints one new `port:code` line. This is the only way to get more codes. Calling
`lofuse share` again in a shared directory fails and points to `lofuse invite`.

3.5 `lofuse invite --read` prints a code that gives readonly access, also on a writable share. On a
readonly share every code is readonly.

3.6 `lofuse revoke` makes all unused codes of the share stop working.

3.7 `lofuse stop` stops sharing the directory. Connected peers are told and disconnected.

3.8 A share stays until it is stopped, even when all codes are used and no peer is connected.

## 4. Mounting

4.1 User calls `lofuse connect host:port:code` in the directory where the remote directory should
appear. It appears as a child directory with the name of the shared directory.

4.2 If that name already exists, lofuse fails before connecting, unless user passes `-o` flag with a
different, non existing name.

4.3 The command returns when the directory is mounted, or prints the error and fails.

4.4 A readonly code gives a readonly mount.

4.5 `lofuse stop NAME` unmounts the directory and removes it.

4.6 If the connection is lost, lofuse reconnects on its own (5.6). Until then the directory stays
and file operations in it fail with an error.

4.7 lofuse gives up after 10 minutes without a connection, or at once when the host says that it
stopped the share or kicked this peer. A host that does not answer is tried until then: it cannot
be told apart from one that is away (5.2). The directory is then unmounted and removed. The reason is
kept and shown by `lofuse list` until the user has seen it once.

## 5. Connection

5.1 Two lofuse servers talk using `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s`. The code is the shared
secret key.

5.2 The code also selects the share. The host answers only if the first message matches a code that
still works. Otherwise it sends nothing.

5.3 One code works for one connection. After that it stops working.

5.4 A code that is not used within 10 minutes stops working. User can change this with `--expire
MINUTES` flag. 0 means the code never expires.

5.5 Codes are created only by commands of the local user, never on request from the network.

5.6 Inside every connection the host gives the peer a fresh code for coming back. Only that peer
knows it. It works once, gives the same access as the code the peer first joined with, and is
replaced on every connection.

5.7 The code for coming back does not expire by 5.4 and is not touched by `lofuse revoke`. It stops
working when the peer is kicked or the share is stopped.

## 6. Managing

6.1 `lofuse list` prints all shares and mounts, one line each: directory, mode, port or remote host,
peers, unused codes, time up.

6.2 `lofuse peers` prints the peers of a share: number, address, mode, connected or away, time
since.

6.3 `lofuse kick NUMBER` disconnects that peer for good. It also works on a peer that is away.

6.4 `lofuse attach` prints what happens on a share or mount (peers joining and leaving, errors)
until the user presses Ctrl-C. Ctrl-C stops the printing only.

6.5 `lofuse stop --all` stops all shares and mounts. The server then exits.

## 7. Protocol

7.1 After the connection is established, the 9p protocol (9P2000.L) runs inside it.

7.2 The host never serves anything outside the shared directory. It does not follow symlinks that
point outside, and it does not go below a mount point inside the shared directory.

7.3 Files appear to the peer as owned by the user who mounted. On the host, all changes are made as
the user who shared.

## 8. Transport

8.1 UDP over IPv4. One port carries all shares and all peers.

8.2 Every packet is encrypted with the keys of its connection (5.1), except the first, which is made
with the code (5.2). The first packet is padded to the largest packet size, so that the answer is
never larger than what asked for it.

8.3 A peer sends the first packet again until the answer comes. The host answers a first packet it
already accepted with the same answer, and does not use up another code for it (5.3).

8.4 lofuse hands over the data in order and without gaps. It sends lost packets again on its own.
A packet counts as lost once 3 packets sent after it are acknowledged, or once one of them is and a
round trip and an eighth has passed since it was sent. A packet that was counted as lost but then
arrives was only overtaken; from then on that many later packets must be acknowledged, up to 64.
When nothing is acknowledged for a little more than a round trip, what is unacknowledged is sent
again. On a path that loses more than a tenth of its packets, a small packet sent alone, and a
repair while few packets are under way, are sent twice. A packet that comes twice, or is replayed by
someone else, is dropped.

8.5 Packets are at most 1200 bytes. The sending rate follows the delay on the path; random loss
alone does not slow it down.

8.6 A peer may change its address while connected. The connection goes on with the address the last
valid packet came from.

8.7 A connection that hears nothing from the other end for 30 seconds is lost (4.6). An idle end
sends a small packet about every 2 seconds so that this does not happen while the other end is there.

8.8 An end that closes the connection tells the other end, which then knows that its peer left and
was not lost.
