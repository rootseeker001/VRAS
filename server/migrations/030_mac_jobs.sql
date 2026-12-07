-- Phase 8v (roadmap item 19, second half): update-now for Macs (agent 0.12.0, job level 5).
--
-- Two new kinds of signed job: brew_upgrade (named Homebrew formulae and casks) and install_apple_updates (named
-- Apple Software Update labels). Nothing else changes: agents.os_type already allows 'macos'.

ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check
    CHECK (kind IN ('upgrade_packages', 'install_windows_updates', 'winget_upgrade', 'install_software',
                    'remove_software', 'run_script', 'brew_upgrade', 'install_apple_updates'));
