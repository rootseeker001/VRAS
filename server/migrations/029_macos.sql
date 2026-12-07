-- Phase 8u (roadmap item 19): macOS agent (0.11.0, read-only).
--
-- Two new places a package can come from: Homebrew ('brew': formulae and casks) and the apps in /Applications
-- ('app'). And a new way updates are listed: Apple's Software Update (manager 'softwareupdate', which also carries
-- Homebrew's outdated list, marked repo = 'brew'). Nothing else changes; agents.os_type already allows 'macos'.

ALTER TABLE installed_packages DROP CONSTRAINT IF EXISTS installed_packages_install_source_check;
ALTER TABLE installed_packages ADD CONSTRAINT installed_packages_install_source_check
    CHECK (install_source IN ('dpkg', 'rpm', 'pip', 'npm', 'wmi', 'registry', 'manual', 'brew', 'app'));

ALTER TABLE machine_update_checks DROP CONSTRAINT IF EXISTS machine_update_checks_manager_check;
ALTER TABLE machine_update_checks ADD CONSTRAINT machine_update_checks_manager_check
    CHECK (manager IN ('apt', 'dnf', 'yum', 'wua', 'softwareupdate'));
