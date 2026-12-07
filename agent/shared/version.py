__version__ = "0.9.0"

# What this agent understands of the job channel, reported to the server so it never sends something we would refuse.
# 1 = update jobs (0.6.0, 0.7.0); 2 = also long-lived jobs that wait for a maintenance window, restarts, retries;
# 3 = also installing and removing catalog software (install_software, remove_software).
JOB_LEVEL = 3
