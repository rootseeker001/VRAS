__version__ = "0.13.0"

# What this agent understands of the job channel, reported to the server so it never sends something we would refuse.
# 1 = update jobs (0.6.0, 0.7.0); 2 = also long-lived jobs that wait for a maintenance window, restarts, retries;
# 3 = also installing and removing catalog software (install_software, remove_software);
# 4 = also running saved scripts (run_script, only where the owner ran 'allow-jobs --allow-scripts');
# 5 = also Mac updates (brew_upgrade, install_apple_updates).
JOB_LEVEL = 5
