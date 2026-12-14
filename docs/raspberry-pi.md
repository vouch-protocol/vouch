# Raspberry Pi

There are ready-made wheels for both kinds of Raspberry Pi OS, so a Pi needs no compiler:

- **64-bit Raspberry Pi OS** (Pi 3, 4, 5 or Zero 2 W): pip picks the Linux aarch64 wheel.
- **32-bit Raspberry Pi OS** (Pi 2, 3, 4, 5 or Zero 2 W): pip picks the Linux armv7 wheel. Raspberry Pi OS already points pip at piwheels, which has 32-bit builds of the packages Vouch Protocol depends on.

Raspberry Pi OS wants Python packages in a virtual environment. Upgrade pip inside it first, so it knows the newest wheel names:

```bash
python3 -m venv ~/vouch-env
~/vouch-env/bin/pip install --upgrade pip
~/vouch-env/bin/pip install vouch-protocol
```

The original Pi Zero, Pi Zero W and Pi 1 use an older ARMv6 chip and have no ready-made wheel. The Raspberry Pi Pico is a microcontroller and does not run Python packages from PyPI. Neither is covered.
