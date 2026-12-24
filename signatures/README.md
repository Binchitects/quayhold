# ClamAV signature files

Put `main.cvd`, `daily.cvd` and `bytecode.cvd` here before `qhctl bundle` to ship them inside the
installer. Without them the installer works the same, and the scanner waits until they are imported
with `qhctl antivirus import <folder>`.

The files come from the ClamAV project (<https://www.clamav.net>) under their own licence. They are
not kept in this repository.
