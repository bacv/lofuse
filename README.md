# lofuse

Share a local directory with another machine over a connection you already have (WireGuard,
SSH tunnel, LAN). Runs in userspace without admin rights, on Linux and macOS.

## Usage

On the machine that has the directory:

```
$ cd ~/project
$ lofuse share
50412:J_bg_B2S1g4LlnLF5nw59P7uAhM6HDp9jFGLtPlGnis
```

On the other machine, with the first machine's address in front of that line:

```
$ lofuse connect 10.0.0.1:50412:J_bg_B2S1g4LlnLF5nw59P7uAhM6HDp9jFGLtPlGnis
mounted /home/me/project read-write
```

The directory appears as `project` under the current one. A code works once and for 10 minutes;
`lofuse invite` prints another one, and `lofuse invite --read` one that cannot change anything.

```
$ lofuse list            # all shares and mounts
$ lofuse peers           # who is connected to the share in this directory
$ lofuse stop project    # unmount, or stop sharing
$ lofuse stop --all
```

`lofuse --help` lists every command. [SPEC.md](SPEC.md) describes how it behaves.

## License

MIT
