# Developing cdescan

Run `python -B -m unittest discover -s tests -v`. Tests use simulated scanners;
they are not authorization to scan a network. Resume uses POSIX file locking,
and production scanning remains a Linux/macOS workflow.

`_version.py` supplies runtime and package metadata. Build with `python -m build`.
The wheel includes `nmap-bootstrap.xsl` beside the scanner module. Smoke-test
help/version and a dry run outside the checkout; inspect the wheel/manifest to
confirm the stylesheet is present. Direct-script usage remains supported.

`MANIFEST.in` lists reviewed source files and tests. Keep local scope, results,
and evidence out of distributions. Preserve upstream stylesheet notices and
do not invent a project license. Existing interactive reports use public CDNs.

The existing suite covers discovery, reporting, and resume with simulated
scanners and XSLT processing where available. Live scanning and native Masscan
resume still require validation on an authorized scan host.
