# Installing Stanch on Linux

Stanch needs Linux 6.2 or later with Landlock, and permission to create user namespaces. It refuses to run anything, with exit code 71, if either is missing.

```sh
sudo apt install build-essential libssl-dev git
make
sudo make install        # /usr/local/bin/stanch, plus the AppArmor profile where it is needed
stanch selfcheck
```

## Why Ubuntu 24.04 needs `sudo make install`

Ubuntu 24.04 lets only programs with an AppArmor profile create user namespaces. `make install` puts the profile in `/etc/apparmor.d/stanch` and loads it. The profile grants that one permission and restricts nothing, because the sandbox does the restricting.

- The profile matches `/usr/bin/stanch` and `/usr/local/bin/stanch` only. A copy in your home directory, or the `build/stanch` you just compiled, is refused.
- The file must belong to root. If anyone could replace it, any program could borrow the permission.
- Running Stanch never needs `sudo`. Stanch refuses to run as root.
- Stanch never asks you to switch the system-wide restriction off.

Ubuntu 22.04 has no such restriction, so `make install` only copies the program there.

## If `stanch selfcheck` refuses

| Message | Meaning |
|---|---|
| AppArmor does not let this copy of Stanch create a sandbox | Run the installed copy, `/usr/local/bin/stanch` |
| This kernel is too old | Landlock is older than version 3. Ubuntu 22.04 needs its newer (HWE) kernel |
| Landlock is not available | The kernel was built or started without Landlock |
| Unprivileged user namespaces are switched off | An administrator disabled them. Stanch cannot work on this system |
