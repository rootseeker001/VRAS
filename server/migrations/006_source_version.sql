-- Phase 4c: the version of the source package a Debian/Ubuntu binary was built from.
-- Some binaries carry their own version (samba's python3-samba is "2:1.4.15+samba4.25.1+dfsg-1"
-- while the source is 4.25.1). CVE ranges and the distro fix data are about the source's version,
-- so matching on the binary's version produced false positives. NULL = same as `version`.
ALTER TABLE installed_packages ADD COLUMN IF NOT EXISTS source_version TEXT;
