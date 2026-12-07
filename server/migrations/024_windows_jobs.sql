-- Phase 8p (roadmap item 14): the job channel also installs Windows updates and upgrades Windows apps.
-- Same table, same signing, same approval rule; only the list of allowed job kinds grows.
--   install_windows_updates : params.packages = KB numbers ("KB5037771"), installed through the Windows Update Agent
--   winget_upgrade          : params.packages = winget package ids ("Mozilla.Firefox"), upgraded with winget
ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check
    CHECK (kind IN ('upgrade_packages', 'install_windows_updates', 'winget_upgrade'));
